# Ephemeral as well as sensitive: a variable that is only sensitive is stored
# in a saved plan file; an ephemeral one is stored nowhere.
variable "client_secret" {
  type      = string
  sensitive = true
  ephemeral = true
}

resource "netbird_identity_provider" "example" {
  name      = "example"
  type      = "oidc"
  client_id = "client-id"
  issuer    = "https://auth.example.com"

  # Write-only: sent to NetBird, never stored in the plan or the state.
  # Change the version to send a new secret; changing the secret alone plans
  # nothing.
  client_secret_wo         = var.client_secret
  client_secret_wo_version = 1
}
