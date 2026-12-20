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
  triggers_replace = [var.host]

  # The key never touches a disk or a command line: it reaches the local
  # shell in an environment variable, printf (a shell builtin) writes it to
  # ssh's standard input, and netbird reads it from there. A remote-exec
  # inline command would upload a script holding the key, which stays on the
  # machine when the command fails. The host also goes in an environment
  # variable: interpolated into the command, a value with shell syntax would
  # run on this machine, where the key is set. Assumes passwordless sudo on
  # the host.
  provisioner "local-exec" {
    command = "printf '%s' \"$NB_SETUP_KEY\" | ssh -- \"admin@$NB_HOST\" 'sudo netbird up --setup-key-file /dev/stdin'"
    environment = {
      NB_SETUP_KEY = ephemeral.netbird_setup_key.bootstrap.key
      NB_HOST      = var.host
    }
  }
}
