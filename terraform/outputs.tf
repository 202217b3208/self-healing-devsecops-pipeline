output "vm_name" {
  value = google_compute_instance.secure_vm.name
}

output "ssh_command" {
  description = "Connect through IAP (needs roles/iap.tunnel.resourceAccessor and roles/compute.osLogin)."
  value       = "gcloud compute ssh ${google_compute_instance.secure_vm.name} --zone ${var.zone} --tunnel-through-iap"
}
