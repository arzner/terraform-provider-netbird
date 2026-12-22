# Peers whose name holds "office", as written (Terraform 1.14 and later).
# A peer two list blocks find is imported under two addresses: write list
# blocks whose filters do not overlap, such as one per naming scheme.
list "netbird_peer" "office" {
  provider = netbird

  config {
    name = "office"
  }
}
