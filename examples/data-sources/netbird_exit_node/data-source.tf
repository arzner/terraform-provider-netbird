# Retrieve exit node by name
data "netbird_exit_node" "example_a" {
  name = "EU Egress"
}

# Retrieve exit node by ID
data "netbird_exit_node" "example_b" {
  id = "d0nq1irl0ubs73c11gr0"
}
