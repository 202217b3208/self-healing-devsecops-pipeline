#!/usr/bin/env bash
# Step 1: GCP Workload Identity Federation for GitHub Actions (keyless auth)
# Usage: edit the 2 values below, then run:  bash setup-wif.sh
set -euo pipefail

# ---------- EDIT THESE ----------
PROJECT_ID="your-gcp-project-id"
GITHUB_REPO="your-github-username/your-repo-name"   # exact case
# --------------------------------

REGION="us-central1"
POOL_ID="github-pool"
PROVIDER_ID="github-provider"
SA_NAME="github-deployer"

if [[ "$PROJECT_ID" == your-* || "$GITHUB_REPO" == your-* ]]; then
  echo "Edit PROJECT_ID and GITHUB_REPO at the top of this file first." >&2
  exit 1
fi

gcloud config set project "$PROJECT_ID"
PROJECT_NUMBER=$(gcloud projects describe "$PROJECT_ID" --format="value(projectNumber)")
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
STATE_BUCKET="${PROJECT_ID}-tfstate"

echo "==> 1.1 Enabling APIs"
gcloud services enable \
  iam.googleapis.com iamcredentials.googleapis.com sts.googleapis.com \
  cloudresourcemanager.googleapis.com compute.googleapis.com \
  iap.googleapis.com storage.googleapis.com

echo "==> 1.2 Creating deployer service account"
gcloud iam service-accounts describe "$SA_EMAIL" >/dev/null 2>&1 || \
  gcloud iam service-accounts create "$SA_NAME" --display-name="GitHub Actions deployer"

echo "==> 1.3 Granting roles"
for ROLE in roles/compute.admin roles/iam.serviceAccountAdmin roles/iam.serviceAccountUser; do
  gcloud projects add-iam-policy-binding "$PROJECT_ID" \
    --member="serviceAccount:${SA_EMAIL}" --role="$ROLE" --condition=None >/dev/null
done

echo "==> 1.4 Terraform state bucket"
gcloud storage buckets describe "gs://${STATE_BUCKET}" >/dev/null 2>&1 || \
  gcloud storage buckets create "gs://${STATE_BUCKET}" \
    --location="$REGION" --uniform-bucket-level-access --public-access-prevention
gcloud storage buckets update "gs://${STATE_BUCKET}" --versioning
gcloud storage buckets add-iam-policy-binding "gs://${STATE_BUCKET}" \
  --member="serviceAccount:${SA_EMAIL}" --role="roles/storage.objectAdmin" >/dev/null

echo "==> 1.5 Workload Identity Pool"
gcloud iam workload-identity-pools describe "$POOL_ID" --location=global >/dev/null 2>&1 || \
  gcloud iam workload-identity-pools create "$POOL_ID" \
    --location="global" --display-name="GitHub Actions pool"

echo "==> 1.6 GitHub OIDC provider (only the main branch of your repo is trusted)"
# Pull-request tokens carry ref refs/pull/N/merge, so they can NOT authenticate to GCP.
CONDITION="assertion.repository == '${GITHUB_REPO}' && assertion.ref == 'refs/heads/main'"
MAPPING="google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.repository_owner=assertion.repository_owner,attribute.ref=assertion.ref"
if gcloud iam workload-identity-pools providers describe "$PROVIDER_ID" \
     --location=global --workload-identity-pool="$POOL_ID" >/dev/null 2>&1; then
  gcloud iam workload-identity-pools providers update-oidc "$PROVIDER_ID" \
    --location="global" --workload-identity-pool="$POOL_ID" \
    --attribute-mapping="$MAPPING" --attribute-condition="$CONDITION"
else
  gcloud iam workload-identity-pools providers create-oidc "$PROVIDER_ID" \
    --location="global" --workload-identity-pool="$POOL_ID" \
    --display-name="GitHub provider" \
    --issuer-uri="https://token.actions.githubusercontent.com" \
    --attribute-mapping="$MAPPING" --attribute-condition="$CONDITION"
fi

echo "==> 1.7 Allow the repo to impersonate the service account"
gcloud iam service-accounts add-iam-policy-binding "$SA_EMAIL" \
  --role="roles/iam.workloadIdentityUser" \
  --member="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${POOL_ID}/attribute.repository/${GITHUB_REPO}" >/dev/null

echo
echo "==> 1.8 Values for GitHub repository variables (not secrets):"
echo "WIF_PROVIDER        = $(gcloud iam workload-identity-pools providers describe "$PROVIDER_ID" --location=global --workload-identity-pool="$POOL_ID" --format='value(name)')"
echo "WIF_SERVICE_ACCOUNT = ${SA_EMAIL}"
echo "GCP_PROJECT_ID      = ${PROJECT_ID}"
echo "TF_STATE_BUCKET     = ${STATE_BUCKET}"
