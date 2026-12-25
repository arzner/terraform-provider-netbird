resource "netbird_account_settings" "example" {
  jwt_allow_groups                       = []
  jwt_groups_claim_name                  = "claim"
  peer_login_expiration                  = 7200
  peer_inactivity_expiration             = 7200
  peer_login_expiration_enabled          = true
  peer_inactivity_expiration_enabled     = true
  regular_users_view_blocked             = true
  groups_propagation_enabled             = true
  jwt_groups_enabled                     = false
  local_mfa_enabled                      = true
  routing_peer_dns_resolution_enabled    = false
  peer_approval_enabled                  = false
  network_traffic_logs_enabled           = false
  network_traffic_packet_counter_enabled = false

  # Requires NetBird 0.85 or newer.
  pq_mlkem_mode = "permissive"

  # For an identity provider that rejects a login hint together with an account
  # picker, such as Microsoft Entra ID. Applies to registered peers that log in
  # again, not to the first login of a new device. Requires NetBird 0.86 or newer.
  peer_login_select_account_enabled = true
}
