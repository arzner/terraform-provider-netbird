# Service users (Terraform 1.14 and later).
list "netbird_user" "service" {
  provider = netbird

  config {
    is_service_user = true
  }
}
