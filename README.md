# Self-Healing DevSecOps Pipeline (Infrastructure Focus)

A $0, keyless CI/CD pipeline that scans Terraform with Checkov, **automatically fixes** a defined set of
misconfigurations by opening a pull request, re-verifies the fix, and only then deploys to GCP.

BITS Pilani WILP Capstone (BSDCHZC499T) - student ID 202217b3208 - courses: Information Security (BSDCHZC311), Software Engineering (BSDCHZC343).

## How it works

```
PR opened -> fmt/validate + unit tests -> Checkov scan
                                           |-- pass -> check green
                                           '-- fail -> remediate.py patches .tf -> Checkov re-scan
                                                          |-- pass -> bot opens autofix PR into your branch
                                                          '-- fail -> reported, needs a human
(check stays red until the fix is merged)

merge to main -> Checkov gate -> WIF login (no keys) -> terraform plan -> [approval] -> apply
weekly / manual -> terraform plan -detailed-exitcode -> drift issue -> optional restore
```

| Path | Purpose |
|---|---|
| `terraform/` | Secure GCP baseline: private VPC/subnet, VM with no public IP, IAP-only SSH, OS Login, Shielded VM, flow logs, minimal service account, GCS remote state. |
| `scripts/remediate.py` | Reads the Checkov JSON and patches the Terraform. Fixes: public IP (CKV_GCP_40), SSH/RDP open to the internet (CKV_GCP_2/3), missing flow logs (CKV_GCP_26), Shielded VM off (CKV_GCP_39). Anything else is reported, not guessed. |
| `tests/` | Unit tests for the remediation script (`python -m unittest discover -s tests`). |
| `.github/workflows/pr-scan-and-heal.yml` | PR scan + self-healing. No cloud credentials. |
| `.github/workflows/deploy.yml` | Keyless deploy from `main`. |
| `.github/workflows/drift-detection.yml` | Scheduled drift detection and gated restore. |
| `setup-wif.sh` | One-time GCP setup of Workload Identity Federation, deployer service account and state bucket. |
| `demo/DEMO.md` | Step-by-step demo script for the viva. |

## One-time setup

1. **GCP**: create a project, set a billing budget alert (e.g. $1), install/login `gcloud` (or use Cloud Shell).
2. **GitHub**: create the repository and push this folder to it (`main` branch).
3. **WIF**: edit `PROJECT_ID` and `GITHUB_REPO` at the top of `setup-wif.sh`, then `bash setup-wif.sh`. Copy the four printed values.
4. **Repository variables** (Settings -> Secrets and variables -> Actions -> Variables; these are not secrets):
   `GCP_PROJECT_ID`, `WIF_PROVIDER`, `WIF_SERVICE_ACCOUNT`, `TF_STATE_BUCKET`.
   Or with the GitHub CLI: `gh variable set GCP_PROJECT_ID --body "<value>"` (repeat for each).
5. **Settings -> Actions -> General -> Workflow permissions**: tick **Allow GitHub Actions to create and approve pull requests**.
6. **Settings -> Branches**: protect `main`; require a pull request and the status check **scan-and-heal**.
7. **Settings -> Environments**: create `production`; add yourself as a required reviewer (manual approval before apply).
   Note: required reviewers on private repos need a paid GitHub plan; on a free private repo skip the reviewer rule or make the repo public.
8. Commit the generated `terraform/.terraform.lock.hcl` after your first `terraform init`.

## Run the checks locally

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m unittest discover -s tests
checkov -d terraform --framework terraform
```
Run Checkov once and note the exact rule IDs it reports; if the baseline fails any check, either fix it or add a
documented `#checkov:skip=<ID>:<reason>` comment (see `main.tf` for the CKV_GCP_38 example). Then pin the Checkov version in `requirements.txt`.

## Cost ($0 design)
- One e2-micro VM, 30 GB standard disk, in `us-central1` (Always Free eligible), GCS state bucket under 5 GB.
- Cloud NAT is **off** by default (`enable_nat = false`). Turn it on only if the VM must reach the internet, and destroy afterwards.
- Run `terraform destroy` after demos (the VM and its disk are the only free-tier-limited items).
- GitHub Actions: free for public repos; 2,000 min/month for private. The pipeline uses a few minutes per run.

## Security design decisions (for the report and viva)
- **Keyless auth**: GitHub OIDC token exchanged for short-lived GCP credentials via Workload Identity Federation; no JSON keys exist.
- **Trust scoping**: the provider only accepts tokens from this repository **and** the `main` branch, so a pull request (including a malicious workflow edit) cannot obtain GCP credentials. PR checks are static analysis only.
- **Human in the loop**: the bot never pushes to `main`; it opens a pull request into the developer's branch. Direct auto-commit to main would bypass review, which is why it is avoided.
- **Loop prevention**: fixes target the feature branch (not `main`), branches starting with `autofix/` are skipped, and remediation runs once per workflow run.
- **GITHUB_TOKEN limitation**: pull requests created with the default token do not trigger workflows, so the re-scan happens inside the same run before the fix PR is opened.
- **Injection hygiene**: user-controlled values (branch names) are passed through environment variables, not interpolated into shell scripts.
- **Known trade-offs**: the deployer service account has broad roles (`compute.admin`, `iam.serviceAccountAdmin`); a custom least-privilege role is the production improvement. Marketplace actions are pinned to major versions; pin to commit SHAs for stricter supply-chain control.
- **Remediation limits**: HCL edits are text-based (brace matching, resource located by address); heredocs and unusual formatting may not be handled. Unsupported findings fail the build for human action.

## Threat model (STRIDE summary)
| Threat | Example | Mitigation |
|---|---|---|
| Spoofing | Someone impersonates the pipeline to GCP | OIDC + repo and branch condition, no static keys |
| Tampering | Malicious Terraform or workflow change | Branch protection, review, Checkov gate, PRs cannot reach GCP |
| Repudiation | Unclear who changed infra | PR history, Actions logs, Cloud Audit Logs |
| Information disclosure | State or secrets leak | Private versioned bucket, no secrets in repo |
| Denial of service | Auto-fix loop burns CI minutes | Single attempt per run, `autofix/` skip, concurrency control |
| Elevation of privilege | Over-privileged service account | Separate minimal VM account; deployer roles documented as a trade-off |

## Verified vs not yet verified
- Verified in development: the remediation script (17 unit tests, plus a round-trip test on this repo's baseline) and workflow YAML syntax.
- **Not yet run end-to-end**: Terraform apply, Checkov on this code, and the GitHub workflows need your GCP project and GitHub repo. Expect to fix small issues on the first runs (Checkov rule IDs/skips, Terraform provider version, IAM propagation delay of a minute or two).
