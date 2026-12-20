# A short-lived token for a second provider configuration acting as a service
# user. Each plan and each apply creates a token, and the provider deletes it
# when the run ends.
ephemeral "netbird_token" "automation" {
  user_id         = netbird_user.automation.id
  name            = "terraform-run"
  expiration_days = 1
}

provider "netbird" {
  alias = "automation"
  token = ephemeral.netbird_token.automation.token
}

data "netbird_groups" "api" {
  provider = netbird.automation
  issued   = "api"

  # When this apply creates the user, Terraform opens the token only during
  # the apply, after the user exists. Without depends_on the data source
  # would read during the plan, with no token for its provider yet.
  depends_on = [netbird_user.automation]
}
