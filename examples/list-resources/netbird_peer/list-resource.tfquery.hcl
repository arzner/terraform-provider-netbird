# Peers whose name holds "office", as written (Terraform 1.14 and later).
list "netbird_peer" "office" {
  provider = netbird

  config {
    name = "office"
  }
}

# The peer with this NetBird address.
list "netbird_peer" "gateway" {
  provider = netbird

  config {
    ip = "100.64.0.1"
  }
}
