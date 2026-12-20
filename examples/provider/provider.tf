# Copyright (c) HashiCorp, Inc.

variable "netbird_token" {
  sensitive   = true
  description = "NetBird Management Access Token"
}

terraform {
  required_providers {
    netbird = {
      source = "registry.terraform.io/arzner/netbird"
    }
  }
}

provider "netbird" {
  token          = var.netbird_token        # Required, unless bearer_token is set
  management_url = "https://api.netbird.io" # Optional, defaults to this value
}

# A self-hosted Management API behind a private CA and an access gateway that
# expects its own credentials in request headers.
variable "gateway_client_secret" {
  sensitive = true
}

provider "netbird" {
  alias          = "self_hosted"
  management_url = "https://netbird.internal.example.com"
  token          = var.netbird_token
  ca_certificate = file("${path.module}/internal-ca.pem")
  headers = {
    "CF-Access-Client-Id"     = "client-id.access"
    "CF-Access-Client-Secret" = var.gateway_client_secret
  }
}
