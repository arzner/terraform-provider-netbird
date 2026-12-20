# All routes of a high-availability network identifier.
data "netbird_routes" "office" {
  network_id = "office"
}

output "office_route_peer_groups" {
  value = data.netbird_routes.office.routes[*].peer_groups
}
