variable "project_id" {
  description = "GCP project ID that hosts the infrastructure."
  type        = string
}

variable "region" {
  description = "GCP region. Keep this in an Always Free region (us-central1, us-east1 or us-west1)."
  type        = string
  default     = "us-central1"
}

variable "zone" {
  description = "GCP zone for the VM."
  type        = string
  default     = "us-central1-f"
}

variable "enable_nat" {
  description = "Create Cloud Router and Cloud NAT so the private VM can reach the internet (small cost while it exists). Leave false to stay at $0."
  type        = bool
  default     = false
}
