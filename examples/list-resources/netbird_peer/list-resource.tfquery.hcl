# Peers whose name contains "office"; NetBird matches each filter as a
# substring (Terraform 1.14 and later).
list "netbird_peer" "office" {
  provider = netbird

  config {
    name = "office"
  }
}
