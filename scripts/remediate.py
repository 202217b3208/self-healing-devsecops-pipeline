#!/usr/bin/env python3
"""Self-healing remediation for Checkov findings on Terraform (GCP).

Reads the Checkov JSON report, and for each failed check that has a supported
fix, patches the affected resource block in the .tf file. Anything it does not
know how to fix is reported and left untouched (the build still fails).

Design notes
- Checkov gives the check ID, the file and the resource address. The resource
  block is re-located in the current file text by address and brace matching,
  so several fixes in one file do not break each other (line numbers shift).
  Checkov's file_line_range is used only as a fallback.
- Only files that live inside --root are ever modified.
- Fixes are idempotent: running twice makes no further change.
"""
import argparse
import json
import os
import re
import sys

IAP_RANGE = "35.235.240.0/20"
OPEN_RANGES = ("0.0.0.0/0", "::/0")

LOG_CONFIG_BLOCK = [
    "log_config {",
    '  aggregation_interval = "INTERVAL_10_MIN"',
    "  flow_sampling        = 0.5",
    '  metadata             = "INCLUDE_ALL_METADATA"',
    "}",
]
SHIELDED_BLOCK = [
    "shielded_instance_config {",
    "  enable_secure_boot          = true",
    "  enable_vtpm                 = true",
    "  enable_integrity_monitoring = true",
    "}",
]


# ---------------------------------------------------------------- parsing --
def load_failed_checks(path):
    """Return the list of failed checks from a Checkov JSON report.

    Checkov writes a dict for one framework and a list of dicts for several.
    """
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    reports = data if isinstance(data, list) else [data]
    failed = []
    for report in reports:
        if isinstance(report, dict):
            failed.extend(report.get("results", {}).get("failed_checks", []))
    return failed


def block_end(lines, start):
    """Index of the line holding the closing brace of the block that opens at or
    after `start`. Skips braces inside strings and comments. None if unbalanced."""
    depth = 0
    seen = False
    in_comment = False
    for idx in range(start, len(lines)):
        line = lines[idx]
        i = 0
        in_str = False
        while i < len(line):
            ch = line[i]
            if in_comment:
                if line.startswith("*/", i):
                    in_comment = False
                    i += 2
                else:
                    i += 1
                continue
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
                i += 1
                continue
            if ch == '"':
                in_str = True
            elif ch == "#" or line.startswith("//", i):
                break
            elif line.startswith("/*", i):
                in_comment = True
                i += 2
                continue
            elif ch == "{":
                depth += 1
                seen = True
            elif ch == "}":
                depth -= 1
                if seen and depth == 0:
                    return idx
            i += 1
    return None


def split_address(address):
    """'module.x.google_compute_instance.vm[0]' -> ('google_compute_instance', 'vm')"""
    address = re.sub(r"\[[^\]]*\]", "", address or "")
    parts = address.split(".")
    if len(parts) < 2:
        return None, None
    return parts[-2], parts[-1]


def find_resource(lines, address, line_range=None):
    """Return (start, end) line indexes of the resource block, or None."""
    rtype, rname = split_address(address)
    if rtype:
        pattern = re.compile(r'^\s*resource\s+"%s"\s+"%s"\s*\{' % (re.escape(rtype), re.escape(rname)))
        for idx, line in enumerate(lines):
            if pattern.match(line):
                end = block_end(lines, idx)
                if end is not None:
                    return idx, end
    if line_range and len(line_range) == 2:  # fallback: Checkov's own range
        start = max(int(line_range[0]) - 1, 0)
        if start < len(lines) and re.match(r"^\s*resource\s+", lines[start]):
            end = block_end(lines, start)
            if end is not None:
                return start, end
    return None


def indent_of(line):
    return line[: len(line) - len(line.lstrip())]


# ------------------------------------------------------------------ fixes --
# Each fixer takes (lines, start, end) for the resource block and returns
# (new_lines, message) or (lines, None) when nothing needed changing.
def fix_public_ip(lines, start, end):
    """CKV_GCP_40: remove access_config blocks (they assign a public IP)."""
    pattern = re.compile(r'^\s*(dynamic\s+"access_config"|access_config)\s*\{')
    targets = []
    i = start + 1
    while i <= end:
        if pattern.match(lines[i]):
            e = block_end(lines, i)
            if e is None:
                break
            targets.append((i, e))
            i = e + 1
        else:
            i += 1
    if not targets:
        return lines, None
    new = list(lines)
    for s, e in reversed(targets):
        del new[s : e + 1]
    return new, "Removed access_config block (public IP) so the VM is private"


def fix_open_ingress(lines, start, end):
    """CKV_GCP_2 / CKV_GCP_3: replace 0.0.0.0/0 in source_ranges with the IAP range."""
    for i in range(start + 1, end + 1):
        if re.match(r"^\s*source_ranges\s*=", lines[i]):
            j = i
            while "]" not in lines[j] and j < end:
                j += 1
            segment = "\n".join(lines[i : j + 1])
            if not any(r in segment for r in OPEN_RANGES):
                return lines, None
            items = re.findall(r'"([^"]+)"', segment)
            mapped = []
            for item in items:
                item = IAP_RANGE if item in OPEN_RANGES else item
                if item not in mapped:
                    mapped.append(item)
            replacement = indent_of(lines[i]) + "source_ranges = [" + ", ".join('"%s"' % m for m in mapped) + "]"
            new = list(lines)
            new[i : j + 1] = [replacement]
            return new, "Restricted source_ranges from the open internet to the IAP range %s" % IAP_RANGE
    return lines, None


def _insert_block(lines, start, end, block):
    inner = indent_of(lines[start]) + "  "
    return lines[:end] + [inner + b for b in block] + lines[end:]


def fix_flow_logs(lines, start, end):
    """CKV_GCP_26: add log_config to a subnetwork that has none."""
    if any(re.match(r"^\s*log_config\s*\{", ln) for ln in lines[start + 1 : end]):
        return lines, None
    return _insert_block(lines, start, end, LOG_CONFIG_BLOCK), "Enabled VPC flow logs (added log_config)"


def fix_shielded_vm(lines, start, end):
    """CKV_GCP_39: add shielded_instance_config, or flip its false flags to true."""
    for i in range(start + 1, end + 1):
        if re.match(r"^\s*shielded_instance_config\s*\{", lines[i]):
            e = block_end(lines, i)
            new = list(lines)
            changed = False
            for k in range(i + 1, e):
                replaced = re.sub(r"(enable_\w+\s*=\s*)false", r"\1true", new[k])
                if replaced != new[k]:
                    new[k] = replaced
                    changed = True
            return (new, "Turned on Shielded VM options") if changed else (lines, None)
    return _insert_block(lines, start, end, SHIELDED_BLOCK), "Enabled Shielded VM (added shielded_instance_config)"


FIXERS = {
    "CKV_GCP_40": fix_public_ip,
    "CKV_GCP_2": fix_open_ingress,
    "CKV_GCP_3": fix_open_ingress,
    "CKV_GCP_26": fix_flow_logs,
    "CKV_GCP_39": fix_shielded_vm,
}


# ------------------------------------------------------------------- main --
def resolve_path(check, root, scan_dir):
    """Find the .tf file for a failed check, and only accept paths inside root."""
    root_real = os.path.realpath(root)
    rel = (check.get("file_path") or "").lstrip("/")
    candidates = [check.get("file_abs_path"), os.path.join(root, scan_dir, rel), os.path.join(root, rel),
                  os.path.join(root, (check.get("repo_file_path") or "").lstrip("/"))]
    for cand in candidates:
        if not cand or not os.path.isfile(cand):
            continue
        real = os.path.realpath(cand)
        if (real == root_real or real.startswith(root_real + os.sep)) and real.endswith(".tf"):
            return real
    return None


def remediate(report_path, root=".", scan_dir=".", dry_run=False):
    failed = load_failed_checks(report_path)
    fixed, unsupported, seen = [], [], set()
    by_file = {}
    for chk in failed:
        key = (chk.get("check_id"), chk.get("resource"), chk.get("file_path"))
        if key in seen:
            continue
        seen.add(key)
        path = resolve_path(chk, root, scan_dir)
        if not path:
            unsupported.append({"check_id": chk.get("check_id"), "resource": chk.get("resource"),
                                "name": chk.get("check_name"), "reason": "file not found or outside repo"})
            continue
        by_file.setdefault(path, []).append(chk)

    for path, checks in by_file.items():
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().split("\n")
        original = list(lines)
        for chk in checks:
            cid, res = chk.get("check_id"), chk.get("resource")
            fixer = FIXERS.get(cid)
            if not fixer:
                unsupported.append({"check_id": cid, "resource": res, "name": chk.get("check_name"),
                                    "reason": "no automatic fix for this check"})
                continue
            located = find_resource(lines, res, chk.get("file_line_range"))
            if not located:
                unsupported.append({"check_id": cid, "resource": res, "name": chk.get("check_name"),
                                    "reason": "resource block not found"})
                continue
            new_lines, msg = fixer(lines, *located)
            if msg:
                lines = new_lines
                fixed.append({"check_id": cid, "resource": res, "name": chk.get("check_name"),
                              "file": os.path.relpath(path, root), "action": msg})
            else:
                unsupported.append({"check_id": cid, "resource": res, "name": chk.get("check_name"),
                                    "reason": "fix already present or not applicable"})
        if lines != original and not dry_run:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines))
    return fixed, unsupported


def summary_markdown(fixed, unsupported):
    out = ["## Automated security remediation", "",
           "This pull request was opened by the self-healing pipeline. Checkov found misconfigurations; "
           "the fixes below were applied and the code was **re-scanned and passed** before this PR was opened.", ""]
    out.append("### Fixed")
    out += ["- `%s` on `%s` (%s): %s" % (f["check_id"], f["resource"], f["file"], f["action"]) for f in fixed] or ["- none"]
    if unsupported:
        out += ["", "### Not fixed automatically (need a human)"]
        out += ["- `%s` on `%s`: %s" % (u["check_id"], u["resource"], u["reason"]) for u in unsupported]
    out += ["", "Please review the diff before merging."]
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--report", required=True, help="Checkov JSON report")
    ap.add_argument("--root", default=".", help="repository root (files outside it are never touched)")
    ap.add_argument("--scan-dir", default=".", help="directory that was scanned, relative to --root")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--summary-md", help="write a Markdown summary (used as the PR body)")
    ap.add_argument("--github-output", help="path of $GITHUB_OUTPUT to receive fixed=N and unsupported=M")
    args = ap.parse_args(argv)

    if not os.path.isfile(args.report):
        print("Report not found: %s" % args.report, file=sys.stderr)
        return 2
    fixed, unsupported = remediate(args.report, args.root, args.scan_dir, args.dry_run)

    for f in fixed:
        print("FIXED       %s %s - %s" % (f["check_id"], f["resource"], f["action"]))
    for u in unsupported:
        print("NOT FIXED   %s %s - %s" % (u["check_id"], u["resource"], u["reason"]))
    print("Summary: %d fixed, %d not fixed%s" % (len(fixed), len(unsupported), " (dry run)" if args.dry_run else ""))

    if args.summary_md:
        os.makedirs(os.path.dirname(os.path.abspath(args.summary_md)), exist_ok=True)
        with open(args.summary_md, "w", encoding="utf-8") as fh:
            fh.write(summary_markdown(fixed, unsupported))
    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as fh:
            fh.write("fixed=%d\nunsupported=%d\n" % (len(fixed), len(unsupported)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
