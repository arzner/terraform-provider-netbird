data "netbird_dns_zones" "internal" {
  name = "internal"
}

output "internal_zone_domains" {
  value = data.netbird_dns_zones.internal.zones[*].domain
}
