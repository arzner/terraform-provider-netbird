# Every posture check that checks the location.
data "netbird_posture_checks" "location" {
  check = "geo_location_check"
}

output "location_posture_check_ids" {
  value = data.netbird_posture_checks.location.ids
}
