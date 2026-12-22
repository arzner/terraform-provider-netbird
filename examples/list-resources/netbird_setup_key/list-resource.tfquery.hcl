# Every setup key (Terraform 1.14 and later). A listed key has no `key`
# value: NetBird shows it only when it creates the key.
list "netbird_setup_key" "all" {
  provider = netbird
  limit    = 500
}
