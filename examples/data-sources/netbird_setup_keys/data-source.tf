# Every revoked setup key.
data "netbird_setup_keys" "revoked" {
  revoked = true
}

output "revoked_setup_key_names" {
  value = data.netbird_setup_keys.revoked.setup_keys[*].name
}
