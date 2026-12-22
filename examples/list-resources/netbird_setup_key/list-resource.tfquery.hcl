# Setup keys (Terraform 1.14 and later). The NetBird API filters setup keys
# by nothing; a list block returns the first 100 by ID unless `limit` says
# otherwise, as here. A listed key has no `key` value: NetBird shows it only
# when it creates the key.
list "netbird_setup_key" "all" {
  provider = netbird
  limit    = 500
}
