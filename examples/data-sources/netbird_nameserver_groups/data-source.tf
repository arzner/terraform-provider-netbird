# Every disabled nameserver group.
data "netbird_nameserver_groups" "disabled" {
  enabled = false
}

output "disabled_nameserver_group_names" {
  value = data.netbird_nameserver_groups.disabled.nameserver_groups[*].name
}
