# Dedicated, minimally privileged identity for the VM (no project roles granted).
resource "google_service_account" "vm_sa" {
  account_id   = "vm-service-account"
  display_name = "VM Service Account (least privilege)"
}

# Free-tier e2-micro VM: private, no public IP, shielded, OS Login only.
resource "google_compute_instance" "secure_vm" {
  #checkov:skip=CKV_GCP_38:Google-managed disk encryption is acceptable for this academic demo (CSEK adds key-management overhead).
  name           = "secure-baseline-vm"
  machine_type   = "e2-micro"
  zone           = var.zone
  can_ip_forward = false

  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
      size  = 30
      type  = "pd-standard"
    }
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  metadata = {
    enable-oslogin         = "TRUE"
    block-project-ssh-keys = "TRUE"
    serial-port-enable     = "FALSE"
  }

  network_interface {
    network    = google_compute_network.vpc_network.id
    subnetwork = google_compute_subnetwork.private_subnet.id
    # INTENTIONAL: no access_config block, so the VM has NO public IP.
  }

  service_account {
    email = google_service_account.vm_sa.email
    # Narrow scopes instead of cloud-platform.
    scopes = [
      "https://www.googleapis.com/auth/logging.write",
      "https://www.googleapis.com/auth/monitoring.write",
    ]
  }
}
