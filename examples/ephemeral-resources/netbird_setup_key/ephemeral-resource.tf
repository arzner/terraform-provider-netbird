# A one-use key for a machine that registers during this apply. Each plan and
# each apply creates a key, and the provider revokes and deletes it when the
# run ends, so the machine has to register before that. A machine that boots
# and registers later needs the netbird_setup_key resource instead.
ephemeral "netbird_setup_key" "bootstrap" {
  name        = "bootstrap-${terraform.workspace}"
  expires_in  = 3600
  usage_limit = 1
  ephemeral   = true
  auto_groups = [netbird_group.ci.id]
}

resource "terraform_data" "enroll" {
  # The key reaches the provisioner without being stored in the plan or the
  # state; a provisioner's connection may use ephemeral values.
  connection {
    host = var.host
    user = "admin"
  }

  provisioner "remote-exec" {
    inline = ["netbird up --setup-key '${ephemeral.netbird_setup_key.bootstrap.key}'"]
  }
}
