data "netbird_peer" "egress_a" {
  name = "egress-a"
}

data "netbird_peer" "egress_b" {
  name = "egress-b"
}

resource "netbird_group" "eu" {
  name = "EU"
}

resource "netbird_exit_node" "example" {
  name        = "EU Egress"
  description = "Internet egress for EU teams"

  peers = [
    # The enabled peer with the lowest metric is the primary.
    { peer_id = data.netbird_peer.egress_a.id, metric = 100, enabled = true },
    { peer_id = data.netbird_peer.egress_b.id, metric = 200, enabled = true },
  ]
}

# A policy decides which peers may use the exit node. NetBird deletes it with
# the exit node, so it is replaced together with it.
resource "netbird_policy" "example" {
  name    = "EU egress"
  enabled = true

  rule {
    name          = "Use the EU exit node"
    action        = "accept"
    bidirectional = false
    enabled       = true
    protocol      = "all"
    sources       = [netbird_group.eu.id]

    destination_resource = {
      id   = netbird_exit_node.example.id
      type = "exit_node"
    }
  }

  lifecycle {
    replace_triggered_by = [netbird_exit_node.example.id]
  }
}
