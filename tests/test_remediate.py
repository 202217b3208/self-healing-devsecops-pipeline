import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import remediate as r  # noqa: E402

INSECURE_VM = '''resource "google_compute_instance" "secure_vm" {
  name         = "vm"
  machine_type = "e2-micro"

  network_interface {
    network    = "n"
    subnetwork = "s"
    access_config {}
  }
}
'''

INSECURE_FW = '''resource "google_compute_firewall" "allow_ssh" {
  name    = "allow-ssh"
  network = "n"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["0.0.0.0/0"]
}
'''

NO_FLOW_LOGS = '''resource "google_compute_subnetwork" "private_subnet" {
  name          = "private-subnet"
  ip_cidr_range = "10.0.1.0/24"
  network       = "n"
}
'''

NO_SHIELDED = '''resource "google_compute_instance" "vm2" {
  name = "vm2"

  network_interface {
    network = "n"
  }
}
'''


def check(cid, resource, file_path, name="x", rng=None):
    return {"check_id": cid, "check_name": name, "resource": resource,
            "file_path": file_path, "file_line_range": rng or [1, 1]}


class RemediateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        os.makedirs(os.path.join(self.root, "terraform"))
        self.report = os.path.join(self.root, "report.json")

    def tearDown(self):
        self.tmp.cleanup()

    def write_tf(self, name, text):
        with open(os.path.join(self.root, "terraform", name), "w") as fh:
            fh.write(text)

    def read_tf(self, name):
        with open(os.path.join(self.root, "terraform", name)) as fh:
            return fh.read()

    def write_report(self, checks, as_list=False):
        body = {"check_type": "terraform", "results": {"failed_checks": checks}}
        with open(self.report, "w") as fh:
            json.dump([body] if as_list else body, fh)

    def run_fix(self, **kw):
        return r.remediate(self.report, self.root, "terraform", **kw)

    # ---- individual fixes ----
    def test_removes_public_ip(self):
        self.write_tf("main.tf", INSECURE_VM)
        self.write_report([check("CKV_GCP_40", "google_compute_instance.secure_vm", "/main.tf")])
        fixed, unsupported = self.run_fix()
        out = self.read_tf("main.tf")
        self.assertEqual(len(fixed), 1)
        self.assertNotIn("access_config", out)
        self.assertIn("network_interface", out)
        self.assertEqual(out.count("{"), out.count("}"))

    def test_removes_multiline_access_config(self):
        text = INSECURE_VM.replace("access_config {}", 'access_config {\n      nat_ip = "1.2.3.4"\n    }')
        self.write_tf("main.tf", text)
        self.write_report([check("CKV_GCP_40", "google_compute_instance.secure_vm", "/main.tf")])
        self.run_fix()
        out = self.read_tf("main.tf")
        self.assertNotIn("access_config", out)
        self.assertNotIn("1.2.3.4", out)
        self.assertEqual(out.count("{"), out.count("}"))

    def test_restricts_open_ssh(self):
        self.write_tf("net.tf", INSECURE_FW)
        self.write_report([check("CKV_GCP_2", "google_compute_firewall.allow_ssh", "/net.tf")])
        fixed, _ = self.run_fix()
        out = self.read_tf("net.tf")
        self.assertEqual(len(fixed), 1)
        self.assertNotIn("0.0.0.0/0", out)
        self.assertIn('source_ranges = ["35.235.240.0/20"]', out)

    def test_open_ranges_deduplicated_and_others_kept(self):
        text = INSECURE_FW.replace('["0.0.0.0/0"]', '[\n    "0.0.0.0/0",\n    "::/0",\n    "10.0.0.0/8",\n  ]')
        self.write_tf("net.tf", text)
        self.write_report([check("CKV_GCP_2", "google_compute_firewall.allow_ssh", "/net.tf")])
        self.run_fix()
        out = self.read_tf("net.tf")
        self.assertIn('source_ranges = ["35.235.240.0/20", "10.0.0.0/8"]', out)

    def test_adds_flow_logs(self):
        self.write_tf("net.tf", NO_FLOW_LOGS)
        self.write_report([check("CKV_GCP_26", "google_compute_subnetwork.private_subnet", "/net.tf")])
        fixed, _ = self.run_fix()
        out = self.read_tf("net.tf")
        self.assertEqual(len(fixed), 1)
        self.assertIn("log_config {", out)
        self.assertEqual(out.count("{"), out.count("}"))
        self.assertTrue(out.rstrip().endswith("}"))

    def test_adds_shielded_vm(self):
        self.write_tf("main.tf", NO_SHIELDED)
        self.write_report([check("CKV_GCP_39", "google_compute_instance.vm2", "/main.tf")])
        self.run_fix()
        out = self.read_tf("main.tf")
        self.assertIn("enable_secure_boot          = true", out)

    def test_flips_false_shielded_flags(self):
        text = NO_SHIELDED.replace("  network_interface", "  shielded_instance_config {\n    enable_secure_boot = false\n  }\n\n  network_interface")
        self.write_tf("main.tf", text)
        self.write_report([check("CKV_GCP_39", "google_compute_instance.vm2", "/main.tf")])
        self.run_fix()
        self.assertIn("enable_secure_boot = true", self.read_tf("main.tf"))

    # ---- behaviour ----
    def test_multiple_fixes_in_one_file(self):
        self.write_tf("all.tf", INSECURE_VM + "\n" + INSECURE_FW + "\n" + NO_FLOW_LOGS)
        self.write_report([
            check("CKV_GCP_26", "google_compute_subnetwork.private_subnet", "/all.tf"),
            check("CKV_GCP_2", "google_compute_firewall.allow_ssh", "/all.tf"),
            check("CKV_GCP_40", "google_compute_instance.secure_vm", "/all.tf"),
        ])
        fixed, unsupported = self.run_fix()
        out = self.read_tf("all.tf")
        self.assertEqual(len(fixed), 3)
        self.assertEqual(unsupported, [])
        self.assertNotIn("access_config", out)
        self.assertNotIn("0.0.0.0/0", out)
        self.assertIn("log_config", out)
        self.assertEqual(out.count("{"), out.count("}"))

    def test_idempotent(self):
        self.write_tf("main.tf", INSECURE_VM)
        self.write_report([check("CKV_GCP_40", "google_compute_instance.secure_vm", "/main.tf")])
        self.run_fix()
        first = self.read_tf("main.tf")
        fixed, unsupported = self.run_fix()
        self.assertEqual(fixed, [])
        self.assertEqual(len(unsupported), 1)
        self.assertEqual(self.read_tf("main.tf"), first)

    def test_unsupported_check_reported_not_changed(self):
        self.write_tf("main.tf", INSECURE_VM)
        self.write_report([check("CKV_GCP_999", "google_compute_instance.secure_vm", "/main.tf")])
        fixed, unsupported = self.run_fix()
        self.assertEqual(fixed, [])
        self.assertEqual(unsupported[0]["check_id"], "CKV_GCP_999")
        self.assertEqual(self.read_tf("main.tf"), INSECURE_VM)

    def test_dry_run_does_not_write(self):
        self.write_tf("main.tf", INSECURE_VM)
        self.write_report([check("CKV_GCP_40", "google_compute_instance.secure_vm", "/main.tf")])
        fixed, _ = self.run_fix(dry_run=True)
        self.assertEqual(len(fixed), 1)
        self.assertEqual(self.read_tf("main.tf"), INSECURE_VM)

    def test_report_as_list_of_frameworks(self):
        self.write_tf("main.tf", INSECURE_VM)
        self.write_report([check("CKV_GCP_40", "google_compute_instance.secure_vm", "/main.tf")], as_list=True)
        fixed, _ = self.run_fix()
        self.assertEqual(len(fixed), 1)

    def test_ignores_files_outside_root(self):
        outside = tempfile.NamedTemporaryFile("w", suffix=".tf", delete=False)
        outside.write(INSECURE_VM)
        outside.close()
        try:
            c = check("CKV_GCP_40", "google_compute_instance.secure_vm", "/nothing.tf")
            c["file_abs_path"] = outside.name
            self.write_report([c])
            fixed, unsupported = self.run_fix()
            self.assertEqual(fixed, [])
            self.assertEqual(len(unsupported), 1)
            with open(outside.name) as fh:
                self.assertEqual(fh.read(), INSECURE_VM)
        finally:
            os.unlink(outside.name)

    def test_falls_back_to_line_range(self):
        self.write_tf("main.tf", INSECURE_VM)
        self.write_report([check("CKV_GCP_40", "module.x.some_other_name", "/main.tf", rng=[1, 11])])
        fixed, _ = self.run_fix()
        self.assertEqual(len(fixed), 1)

    def test_braces_in_strings_and_comments(self):
        text = '''resource "google_compute_instance" "secure_vm" {
  name = "a}b{c"   # } stray
  // { another
  network_interface {
    access_config {}
  }
}
'''
        self.write_tf("main.tf", text)
        self.write_report([check("CKV_GCP_40", "google_compute_instance.secure_vm", "/main.tf")])
        fixed, _ = self.run_fix()
        out = self.read_tf("main.tf")
        self.assertEqual(len(fixed), 1)
        self.assertNotIn("access_config", out)
        self.assertIn('"a}b{c"', out)

    def test_cli_writes_summary_and_outputs(self):
        self.write_tf("main.tf", INSECURE_VM)
        self.write_report([check("CKV_GCP_40", "google_compute_instance.secure_vm", "/main.tf")])
        md = os.path.join(self.root, "out", "summary.md")
        gh = os.path.join(self.root, "gh_output")
        code = r.main(["--report", self.report, "--root", self.root, "--scan-dir", "terraform",
                       "--summary-md", md, "--github-output", gh])
        self.assertEqual(code, 0)
        with open(md) as fh:
            self.assertIn("CKV_GCP_40", fh.read())
        with open(gh) as fh:
            self.assertIn("fixed=1", fh.read())

    def test_missing_report_returns_error_code(self):
        self.assertEqual(r.main(["--report", os.path.join(self.root, "nope.json")]), 2)


if __name__ == "__main__":
    unittest.main()
