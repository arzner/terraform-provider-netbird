resource "netbird_reverse_proxy_token" "example" {
  name       = "proxy-eu1"
  expires_in = 7776000 # 90 days

  # Replacing the token revokes the old one in the same apply, which
  # disconnects the proxies that use it until they get the new token.
  # create_before_destroy keeps the old token if creating the new one fails;
  # to rotate without a gap, add a second token and move the proxies first.
  lifecycle {
    create_before_destroy = true
  }
}
