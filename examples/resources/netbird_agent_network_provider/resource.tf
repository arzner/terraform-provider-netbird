# Ephemeral as well as sensitive: a variable that is only sensitive is stored
# in a saved plan file; an ephemeral one is stored nowhere.
variable "openai_api_key" {
  type      = string
  sensitive = true
  ephemeral = true
}

# The account needs an Agent Network gateway before agents have anywhere to send
# traffic, and creating a provider does not make one. Bootstrap it with a
# netbird_agent_network_settings resource (see its example) and depend on it, so
# the endpoint exists before the provider that routes through it.
resource "netbird_agent_network_provider" "openai" {
  provider_id  = "openai_api"
  name         = "OpenAI Production"
  upstream_url = "https://api.openai.com"

  # Write-only: sent to NetBird, never stored in the plan or the state. Change
  # the version to send a new key; changing the key alone plans nothing.
  api_key_wo         = var.openai_api_key
  api_key_wo_version = 1

  depends_on = [netbird_agent_network_settings.main]

  models = [
    {
      id                  = "gpt-4o-mini"
      input_per_1k        = 0.00015
      output_per_1k       = 0.0006
      cached_input_per_1k = 0.000075
    },
    {
      id            = "gpt-4o"
      input_per_1k  = 0.005
      output_per_1k = 0.015
    },
  ]
}
