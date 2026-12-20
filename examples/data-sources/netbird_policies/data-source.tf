# Every disabled policy.
data "netbird_policies" "disabled" {
  enabled = false
}

output "disabled_policy_names" {
  value = data.netbird_policies.disabled.policies[*].name
}
