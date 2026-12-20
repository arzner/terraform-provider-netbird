data "netbird_networks" "office" {
  name = "Office"
}

output "office_network_ids" {
  value = data.netbird_networks.office.ids
}
