# Groups created through the API, the ones to manage with Terraform: groups
# that an integration or JWT group sync issues are kept by that source.
# `terraform query -generate-config-out=groups.tf` writes a resource and an
# import block for each (Terraform 1.14 and later).
list "netbird_group" "api" {
  provider = netbird

  config {
    issued = "api"
  }
}
