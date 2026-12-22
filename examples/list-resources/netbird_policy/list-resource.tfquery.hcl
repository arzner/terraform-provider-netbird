# Policies with their rules (Terraform 1.14 and later). The NetBird API
# filters policies by nothing; a list block returns the first 100 by ID
# unless `limit` says otherwise.
list "netbird_policy" "all" {
  provider         = netbird
  include_resource = true
  limit            = 1000
}
