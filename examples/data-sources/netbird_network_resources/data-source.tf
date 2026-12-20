data "netbird_network" "office" {
  name = "Office"
}

# The subnets of a network.
data "netbird_network_resources" "subnets" {
  network_id = data.netbird_network.office.id
  type       = "subnet"
}

output "subnet_addresses" {
  value = data.netbird_network_resources.subnets.resources[*].address
}
