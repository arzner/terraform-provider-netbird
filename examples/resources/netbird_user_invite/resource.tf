resource "netbird_group" "developers" {
  name = "developers"
}

resource "netbird_user_invite" "example" {
  email       = "jane@example.com"
  name        = "Jane Doe"
  role        = "user"
  auto_groups = [netbird_group.developers.id]
  expires_in  = 604800 # one week
}

# The token to send to the invited user, for example through a secret store.
output "invite_token" {
  value     = netbird_user_invite.example.invite_token
  sensitive = true
}
