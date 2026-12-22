# Every policy, with its rules (Terraform 1.14 and later). The NetBird API
# filters policies by nothing.
list "netbird_policy" "all" {
  provider         = netbird
  include_resource = true
}
