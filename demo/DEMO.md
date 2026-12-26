# Demo script (5 minutes)

Goal: show "break it, watch it fail, watch it fix itself, watch it deploy".

## 1. Break it
Create a branch and introduce a vulnerability, e.g. in `terraform/main.tf` give the VM a public IP:

```hcl
  network_interface {
    network    = google_compute_network.vpc_network.id
    subnetwork = google_compute_subnetwork.private_subnet.id
    access_config {}          # <-- public IP (CKV_GCP_40)
  }
```

Optional second break in `terraform/network.tf`:

```hcl
  source_ranges = ["0.0.0.0/0"]   # <-- SSH open to the internet (CKV_GCP_2)
```

Open a pull request into `main`.

## 2. Watch it fail
The "PR security scan and self-healing" check runs Checkov and fails.

## 3. Watch it fix itself
The workflow runs `scripts/remediate.py`, re-scans, and opens a new PR
(`autofix/pr-<n>-run-<id>`) targeting your branch. Review the diff and merge it.

## 4. Watch it pass and deploy
Merging the fix updates your original PR; the scan now passes. Merge it into `main`
and the "Deploy to GCP" workflow authenticates with Workload Identity Federation and applies.

## 5. Drift
In the GCP console, edit the `allow-iap-ssh` firewall rule. Run "Drift detection" manually:
it opens an issue. Run it again with **restore** ticked to re-apply the declared configuration.

## Local dry run (no GitHub needed)
```bash
pip install -r requirements.txt
checkov -d terraform --framework terraform -o json --output-file-path reports
python scripts/remediate.py --report reports/results_json.json --root . --scan-dir terraform --dry-run
```
