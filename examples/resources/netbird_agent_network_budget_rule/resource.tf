resource "netbird_agent_network_budget_rule" "contractors" {
  name    = "Contractors"
  enabled = true

  # Empty target_groups and target_users bind the rule to every caller.
  target_groups = [netbird_group.contractors.id]

  token_limit = {
    enabled        = true
    user_cap       = 1000000
    window_seconds = 86400
  }

  budget_limit = {
    enabled        = true
    group_cap_usd  = 200.0
    window_seconds = 2592000
  }
}
