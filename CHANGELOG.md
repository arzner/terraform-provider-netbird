# Changelog

All notable changes of the arzner fork are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). Each release names the upstream
commit of [netbirdio/terraform-provider-netbird](https://github.com/netbirdio/terraform-provider-netbird)
it is based on.

## [Unreleased]

Based on upstream `22f1edb`. Of the upstream commits after `4aa1f36`,
[#244](https://github.com/netbirdio/terraform-provider-netbird/pull/244) and
[#268](https://github.com/netbirdio/terraform-provider-netbird/pull/268) were already in the fork
(#2, #5), and [#289](https://github.com/netbirdio/terraform-provider-netbird/pull/289) is ported
below without its NetBird bump, since the fork is on v0.85 (#124).

### Added

- List resources `netbird_group`, `netbird_peer`, `netbird_policy`, `netbird_setup_key` and
  `netbird_user` for `terraform query` (Terraform 1.14 and later) (#210). Each result carries the
  resource identity, and `terraform query -generate-config-out` writes resource and import blocks
  as an import of the object reads it. When Terraform asks for resource bodies
  (`include_resource`, `-generate-config-out`), the provider checks each object. Where it
  cannot tell that the generated configuration is safe to apply, it leaves the object out with a
  warning that names the object and the attribute, and the query goes on. The warning says either
  to import the object by hand, for a string that forces replacement and is valid JSON (Terraform
  may write `null ` as `jsonencode(null)`) or an attribute Terraform would write so that it does
  not read back (a map key `for`), or to correct it in NetBird first, for a value the resource's
  own validation refuses (a port `00080`; an import by hand works, but an attribute left out can
  change on a later update). An object holding a string or map key outside Unicode normal form C
  (an SSH local user name with a Kelvin sign) is left out with one warning per field, as Terraform
  holds strings in NFC and the provider cannot guarantee the exact spelling; where an ID or two
  keys that differ only in normalization make the read fail too, the warnings say to correct the
  object in NetBird before importing it. A listed peer is fetched as a read fetches it, so its
  `groups` leave out a group that refers to it as a resource only, and matched again: a peer
  that changed so that it no longer matches, or is gone, is not listed. Another JSON string that Terraform would re-encode is
  listed with a warning that gives the assignment to write in the generated block. Two list
  blocks that find the same object import it under two addresses. Filters:
  `name` (a literal substring), `ip` and `mac` (exact) for peers, sent to the NetBird API as far
  as it matches them and checked by the provider; `is_service_user` for users; `name` and
  `issued` for groups. The group `All`, which NetBird refuses to change, is not listed. Policies
  and setup keys have no filters. A list block returns the first 100 objects by ID unless its
  `limit` says otherwise. OpenTofu has no list resources; the plural data sources with `import`
  blocks do the same there.
- `netbird_reverse_proxy_service`: `target_type = "cluster"`, a target that points at a proxy
  cluster: `target_id` is the cluster's address, NetBird keeps the configured `host`, and serves
  the target only on a cluster whose every active proxy supports private mode. NetBird does not
  check that the cluster exists, and it does not dial `target_id`: the destination is `host` and
  `port`. The plan applies NetBird's rules: `options.direct_upstream` must be true in every mode
  (NetBird's refusal would quote the host), and an HTTP service needs a `host` that passes the
  direct upstream rules, while TCP, UDP and TLS services check none (the proxy still dials an L4
  target through its embedded client; the plan does not warn about `direct_upstream` there, since
  NetBird requires it). An imported
  cluster target of an L4 service is no longer held to the rules of a peer target. A `host` left
  out of a cluster or subnet target keeps the stored one of the current target with the same
  `target_type` and `target_id`, at any index (#221), when that pair occurs once among the current
  and once among the configured targets, so an imported service plans no change and a rename, a
  port change or a reorder does not drop the host. Where several targets share the pair, nothing
  tells them apart, and leaving the host out of one stops an in-place update before it writes ("Host
  needed") instead of moving a backend to another path; the plan only warns, as it may be the
  first plan of a replacement. An `ignore_changes` on `targets[N].host` keeps hosts by index, as
  Terraform defines it, so that check does not apply there. Any other target plans `""`, as NetBird stores, and never takes
  another target's host; with a `target_id` or `target_type` not known yet the host is known
  after apply, also on a target next to one whose pair is not known yet and may turn out the
  same. A host the plan knows, configured or kept by `ignore_changes`, is never ambiguous. The type exists in every supported NetBird version (#144).
- Resource identity for every importable resource (#209).
  An `import` block can name the object by its identity instead of an import ID (Terraform and
  OpenTofu 1.12 and later): `id`, and for an object NetBird names within another, the parent's ID
  too (`zone_id` of `netbird_dns_record`, `network_id` of `netbird_network_resource` and
  `netbird_network_router`, `user_id` of `netbird_token`). Import IDs keep working; each
  resource's documentation shows both forms. Identities go through the check for IDs outside
  Unicode normal form C like states do.
- Ephemeral resources `netbird_setup_key` and `netbird_token` (Terraform 1.10+, OpenTofu
  1.11+) create a setup key or a personal access token for one run, without storing it in the
  plan or the state: Open creates it, and Close revokes and deletes the setup key or deletes the
  token. Each plan and each apply creates one (unless an argument is unknown until the apply), so
  use them for a secret needed only during the run, such as a provisioner that registers a
  machine or a second provider configuration; the resources of the same names stay for keys and
  tokens that have to outlive the run. A key or token already gone counts as closed, a failed
  close warns with its ID and the HTTP status only, a create that may have succeeded without a
  readable answer is cleaned up, or reported for a lookup by its configured name, and the setup
  key is reusable with `usage_limit` uses (default 1) (#67).
- Write-only secrets on `netbird_reverse_proxy_service`: `auth.password_auth.password_wo`,
  `auth.pin_auth.pin_wo` and `auth.header_auths[*].value_wo`, each with its required
  `*_wo_version`, send the secret to NetBird without storing it in the plan or the state
  (Terraform 1.11+, OpenTofu 1.11+). NetBird never returns a secret, so every create and every
  update sends the configured secret of each enabled method and header auth, stored or write-only
  (header auths matched by name): a secret rotated outside Terraform is reverted by the next update
  of the service. A version only plans an update: changing a write-only value alone plans nothing,
  so change its version. A replacement sends every secret from the configuration.
  `header_auths[*].value` is now optional: set it or `value_wo`. A blank write-only secret, or one
  without its version, is refused at plan. `ignore_changes` on individual `header_auths` fields is
  not supported: ignore `auth.header_auths` as a whole or not at all. The apply refuses, before
  writing anything, an update whose planned header auths are neither the configuration's nor the
  state's unchanged, one that would keep a stored secret through `ignore_changes` while its
  write-only variant is set, and one whose service changed on the server after the plan in any
  compared field (#198). A method or header auth enabled outside Terraform with nothing else
  changed is already what the plan applies, so the update goes ahead and replaces the secret set
  outside with the configured one; an outside change that also touches a compared field stops the
  update. v0.2.0 restored stored header values by position on refresh, so a state it wrote or
  refreshed (also after this version) may pair a value with another name. Each create and update
  records in the private state, for every header auth with a stored value (enabled or disabled),
  its name and a SHA-256 hash of the value; with `auth.header_auths` ignored, an update that
  would keep a stored value the configuration does not set for that name stops before writing
  anything unless the value is the one recorded for the name. One apply without that
  `ignore_changes` sends the configured values.
- Write-only secrets: `netbird_identity_provider.client_secret_wo` and
  `netbird_agent_network_provider.api_key_wo` send the secret to NetBird without storing it in the
  plan or the state (Terraform 1.11+, OpenTofu 1.11+). Each is sent on create and, on update, only
  when its `*_wo_version` changes, since the provider cannot see a changed value. One of the
  stored attribute (`client_secret`, `api_key`, now optional) and its write-only variant is
  required, not both; an empty or blank secret is refused at plan, as NetBird reads an empty
  client secret as "keep the stored one" and refuses a blank API key only at create. Pass the
  secret in a variable declared `ephemeral = true` as well as `sensitive = true`: a variable that
  is only sensitive is stored in a saved plan's variables. To migrate, replace the stored
  attribute with the write-only one, set the version and remove the stored attribute from
  `ignore_changes`: the next apply updates in place, sends the secret and removes the old value
  from the state. A plan that keeps the stored value through `ignore_changes` is refused, as it
  would send the old value again on the next version bump (#67).
- Data sources `netbird_setup_keys`, `netbird_posture_checks`, `netbird_nameserver_groups` and
  `netbird_dns_zones`, in the shape of `netbird_policies` and the others (#188): the items have
  the attributes of the singular data source and are sorted by ID, an empty result is not an
  error, and at least one filter is required. `netbird_setup_keys` filters by `name`, `type` and
  `revoked`, and like `netbird_setup_key` does not expose the key value. `netbird_posture_checks`
  filters by `name` and by `check`, a kind of check such as `geo_location_check`; NetBird refuses
  a new posture check with a name in use but lets an update rename one to it, so `name` can match
  several. `netbird_nameserver_groups` filters by `name` and `enabled`, and `netbird_dns_zones` by
  `name` and `domain`, compared case-sensitively in Unicode normal form C, as NetBird keeps the
  spelling it was given (#69).
- `netbird_reverse_proxy_service`: `meta.created_at` and `terminated`, as NetBird reports them;
  the data source also has `meta.status` and `meta.certificate_issued_at`. The resource leaves
  those two out: NetBird answers a create with `pending`, and the proxy reports the actual status
  and certificate right after, so the resource would hold values that are out of date after
  every apply. `created_at` is read back after a create, so it has the precision NetBird stores
  (microseconds on PostgreSQL), and a state from an earlier version plans both as known after
  apply (#101).
- `netbird_reverse_proxy_token`: create and revoke the account-scoped access tokens that
  self-hosted proxies register with. The API cannot change a token, so `name` and `expires_in`
  replace it and destroy revokes it; a token revoked elsewhere is planned anew. `token` is
  sensitive and set only on create; an import takes `expires_in` from the token's timestamps
  (#70; upstream
  [#297](https://github.com/netbirdio/terraform-provider-netbird/pull/297) by tioan).
- Data sources `netbird_policies`, `netbird_networks`, `netbird_network_resources` and
  `netbird_routes` list the objects matching their filters, in the shape of `netbird_groups` and
  `netbird_users`: an empty result is not an error, the items are sorted by ID and have the
  attributes of the singular data source (its schema and mapping are reused, lists sorted as
  there), and names match in Unicode normal form. `netbird_policies` filters by `name` and
  `enabled`, and `netbird_routes` by `network_id` and `enabled`, each needing at least one,
  `netbird_networks` takes a required `name`; `netbird_network_resources` lists the resources of a `network_id`,
  optionally by `name`, `type` and `enabled`. NetBird 0.84 and 0.85 serve these lists without
  server-side filters, so the provider filters them (#69).
- `netbird_peer`: `ip` can be set to move the peer to another IPv4 overlay address in the account's
  `network_range`; left out, the server-assigned address is kept. NetBird refuses an address
  outside the range, a reserved one or one another peer has, before it changes anything else in
  the same apply; the move is sent on its own, before the other changes. The peer's DNS records
  and NetBird network maps update to the new address; anything that uses the old address
  literally does not follow the change. Checked at plan only for a canonical dotted IPv4 address
  (an IPv4-mapped IPv6 form is refused); the range is the server's (#68).
- `netbird_user_invite`: invite links for new local users of NetBird's embedded identity provider
  (`/api/users/invites`; it needs local authentication enabled, otherwise NetBird refuses invites
  with HTTP 412). `email`, `name`, `role` (any role but `owner`) and `auto_groups` replace the
  invite when changed, since NetBird has no update for it; a new `expires_in` (3600 to
  2147483647 seconds) regenerates it in place with a new `invite_token` (sensitive, returned only
  on create and regenerate, so an import cannot recover it, and null after a regeneration outside
  Terraform) and `expires_at`. Accepting the invite deletes it on the server; while a user with its
  email exists, the resource stays with `accepted = true` instead of being created again, and a new
  `name`, `role` or `auto_groups` for that email (compared case-insensitively, as NetBird does), or
  an email known only at apply, is refused at plan (#71).
- `netbird_agent_network_budget_rule` resource and data source: account-level Agent Network budget
  rules, token and USD caps bound to groups and users that apply across all Agent Network
  policies, the lowest cap winning; with no targets a rule applies to every caller. A per-user cap
  applies to every caller the rule applies to, while a group cap only counts against a target
  group the caller is in. The caps have the same shape and plan-time checks as a policy's (#156). NetBird 0.84 and 0.85 serve the same
  API. The target lists keep the order they are given in the resource and are sorted in the data
  source, as for routes (#76).
- `netbird_agent_network_policy`: the descriptions of `token_limit` and `budget_limit` say that
  leaving the block out keeps the cap from the state the plan was made with, which the apply
  writes back, so a change made in NetBird in between is overwritten. An enabled limit with a cap
  known only at apply is no longer refused while planning for having no positive cap.
- Provider: connection settings for a self-hosted Management API behind a private CA or an
  authenticating proxy (#157). `ca_certificate` (or `NB_CA_CERTIFICATE`) takes PEM certificates the
  server's chain may end in, besides the system's. `insecure_skip_verify` (or
  `NB_INSECURE_SKIP_VERIFY`) turns off the check of the Management API's certificate and connects to
  it directly, ignoring `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`, so that no proxy's certificate
  goes unchecked as well; it is documented as unsafe, warns on every run, and cannot be `true`
  while a CA is set. `headers`, a sensitive map, adds headers to every request; the provider
  neither logs them nor repeats them in an error, but like all sensitive values they are stored in
  a saved plan, and Go's HTTP/2 debug logging or a capture of the provider protocol records them.
  Headers the provider sets itself (`Authorization`, `Accept`, `Accept-Encoding`, `Content-Type`,
  `User-Agent`, ...), `Proxy-Authorization`, `Proxy-Authenticate` and the hop-by-hop ones are
  refused. `bearer_token` (or `NB_BEARER_TOKEN`) authenticates with an access token (JWT) from
  NetBird's identity provider instead of a personal access token; only one of `token` and
  `bearer_token` can be set, a value in the provider block wins over either environment variable,
  setting both `NB_PAT` and `NB_BEARER_TOKEN` is an error, and an empty `token` or `bearer_token`
  in the block is refused. While any of these is unknown during planning, the provider sends no
  request, as for `management_url`. An empty `NB_PAT` now counts as unset, like an empty
  `NB_BEARER_TOKEN`, instead of sending an empty token.

- Provider: `request_timeout` (or `NB_REQUEST_TIMEOUT`, default 30 seconds) bounds each attempt
  of a Management API request, from connecting to reading the whole answer, and `max_retries`
  (or `NB_MAX_RETRIES`, default 4) retries failed requests with exponential backoff, or as long
  as `Retry-After` asks, up to a minute. A stalled server used to hold a plan or apply forever,
  and a single throttled or dropped request failed the run. Only reads and deletes (GET, HEAD
  and DELETE) are retried, after an answer 429, 502, 503 or 504, a connection error or an
  attempt that ran out of time. Creates and updates (POST, PUT and PATCH) are attempted once by
  the client: they are never retried, Go's HTTP transport cannot resend them, and their
  redirects are not followed. `max_retries = 0` turns the provider's retries off; Go's HTTP/2
  transport may still resend a GET the server reports it did not process (#66; upstream
  [#161](https://github.com/netbirdio/terraform-provider-netbird/pull/161) by Kalle Kiviaho, whose
  attribute names this keeps).
- Read-only attributes for response fields the resources and data sources left out (#101):
  - `netbird_user` resource and data source, and the items of `netbird_users`: `idp_id` (the
    identity provider connector encoded in the user's ID, in the form NetBird's embedded
    identity provider uses), `pending_approval` (null when an external identity provider does not
    return the user's profile, as for `is_blocked`) and `permissions` (`is_restricted`, and
    `modules` as a map of module to a map of operation to whether it is allowed). NetBird reports
    permissions only to a regular user about itself, so they are read with one more request when
    the provider's own user is read, and are null for every other user, for a service user, and
    when that request fails, which never fails the read.
  - `netbird_token` resource and data source: `created_by`, the user who created the token.
  - `netbird_network` resource and data source: `routing_peers_count`, as NetBird counts it: a
    peer reached through several of a router's groups, or through several routers, counts each
    time. It changes with the network's routers and their peer groups, so a read takes the new
    count without planning a change.
  - `netbird_reverse_proxy_domain` resource and data source: `require_subdomain`,
    `supports_crowdsec`, `supports_custom_ports` and `supports_private`, the capabilities the
    proxies of the domain's cluster report; null while none has reported them, and
    `require_subdomain` is always null for a custom domain. The resource reads them by listing the
    domain after creating it, since the answer to the create leaves them out.
  - `netbird_peer` resource and data source: `disapproval_reason` (why the server reports the
    peer as requiring approval, null while it is approved), `local_flags` (the settings the
    peer's agent last reported, such as `block_inbound` or `rosenpass_enabled`; a flag the server
    does not report is null, as `pq_mlkem_enabled` and `pq_mlkem_strict` before NetBird 0.85) and
    `network_addresses` (the interfaces the agent last reported, each with `net_ip` and `mac`).
    They change with what the agent reports, so an update plans them as known after apply.
    `created_at` and `ephemeral`, which do not change for a peer, are now planned from the state
    while the `id` stays the same (and the state has them) instead of as known after apply. When
    `ignore_changes` keeps a value of one of these five that the peer no longer has, the apply
    refuses before it changes anything. `netbird_peers` returns IDs only and is unchanged.

### Changed

- **Behaviour change:** `netbird_reverse_proxy_service`: a refresh reads the targets in the order
  NetBird holds them, so a reorder made outside Terraform shows in the plan, and the apply
  restores the configured order (#221). Before, a refresh put the targets back in the stored order
  whenever that routed alike (#50, #115), which hid such a reorder. NetBird loads targets without
  an `ORDER BY`, but every write replaces a service's targets in the order sent, and a read
  answers in that order. Values the state keeps beyond NetBird's answer stay on the target they
  belong to, never on the one at the same index: a configured path or duration spelling stays on
  a target whose endpoint (target ID, type, port, protocol and path as written) occurs once in
  state and once on the server, and on any other target that means what a stored target says;
  a target that shares its endpoint and means what no stored target says keeps the server's
  spelling. A `host` left out of a cluster or subnet target keeps the one of the current target
  with the same `target_type` and `target_id` wherever it moved; where several targets share that
  pair, nothing tells them apart and an in-place update still stops before it writes ("Host
  needed"), and an `ignore_changes` on `targets[N].host` still keeps hosts by index, as Terraform
  defines it. Header auth secrets stay with their header name (#216). The first plan after upgrading shows a reorder where NetBird already holds
  the targets in another order than the configuration; applying it writes the configured order.
- **Behaviour change:** an Optional attribute left out of the configuration now keeps the value
  NetBird holds on an update, instead of being reset to the provider's default (#212). A new object
  still gets that default. Before, a `description` set in the dashboard was cleared by an
  unrelated rename of the network, a router's `metric` went back to 9999 and a route disabled in
  the dashboard was re-enabled. This applies to the `description` of networks, network
  resources, routes and nameserver groups; `enabled` of network resources, routers, routes,
  nameserver groups, DNS zones, policies, reverse proxy services and the agent network provider,
  policy and budget rule; router and route `metric`, `masquerade` and `keep_route`; DNS record
  `ttl`; DNS zone `enable_search_domain`; nameserver group `domains` and `search_domains_enabled`;
  setup key `type` and `expiry_seconds` (a key whose configuration leaves them out is no longer
  planned for replacement: before, an imported reusable key without `type`, or a key created with
  an expiry whose configuration dropped `expiry_seconds`, was replaced by a new key); the agent network provider's `skip_tls_verification`, the policy's
  `guardrail_ids`, the budget rule's `target_groups` and `target_users`, the guardrail's
  `model_allowlist.enabled`, `prompt_capture.enabled` and `redact_pii`, and the fields of
  `token_limit` and `budget_limit`; and the reverse proxy service's `pass_host_header` and
  `rewrite_redirects`. A configuration that relied on leaving one of these out to reset it must
  now set the value. A change made in NetBird between the plan and the apply still stops the
  apply (#189). Fields of nested list elements (policy rules, nameservers, reverse proxy
  targets) keep their provider default: they are matched by position, so there is no stored value
  to keep, and NetBird requires some of them (a rule's `action` and `protocol`) in a request. Checks
  across attributes moved from configuration validation to the plan, where they see the adopted
  values: a reusable key with `usage_limit` whose configuration drops `type`, or an enabled limit
  whose configuration drops a cap, is checked on the planned value instead of being refused as
  one-off or uncapped. A configuration that contradicts itself is still refused by every plan,
  including the refresh that `terraform destroy` runs first; `terraform destroy -refresh=false`
  now goes through. An imported key has no `expiry_seconds` (NetBird reports an expiry date but
  no lifetime) and keeps none while the configuration leaves it out. A value set later is checked
  against the key's timestamps: one the key cannot have been created with (a lifetime for a key
  that never expires, `0` for one that does, or a lifetime shorter than the time from its
  `updated_at` or `last_used`, whichever is earlier, to its expiry) replaces the key, since an update cannot send it, and so does a
  value known only at apply; any other is recorded as configured, which the provider cannot
  verify further. A negative `expiry_seconds` is refused at plan time instead of replacing the
  key with one NetBird refuses to create.
- **Behaviour change:** a route's `access_control_groups` and `skip_auto_apply`, a policy's
  `source_posture_checks` and a posture check's `description` left out of the configuration now
  keep what NetBird holds on an update (#215). Before, NetBird rebuilt the route or policy from
  the request and the provider sent nothing, so an unrelated change cleared the access control
  groups and the posture checks set in the dashboard and reset `skip_auto_apply` to `false`; the
  posture check description was sent empty. Set `[]`, `false` or `""` to clear them; a route's
  `access_control_groups = []` no longer fails with "Provider produced inconsistent result after
  apply", since NetBird reports no groups as none at all (after an import, a configured `[]` takes
  one apply that leaves the membership unchanged). Removing `client_secret_wo_version` or
  `api_key_wo_version` from the configuration no longer sends the write-only secret again: left out,
  it is sent only on create, as documented, so a secret rotated in NetBird is not overwritten. Every
  Optional attribute's description now says what leaving it out does: the object keeps the
  value, it is reset to a default, it is cleared, or NetBird refuses it.
- `netbird_reverse_proxy_service`: header auths whose names repeat (without regard to letter case)
  are refused, whether their values are stored or write-only: NetBird keeps only the last nonempty
  value of a name, so a repeated name has no meaning. An enabled password or PIN method needs its
  secret in the configuration, as an enabled header auth already did: every write sends it, and
  one without is refused at plan ("Secret required"); an update that `ignore_changes` leaves
  without one stops before writing. An empty stored `password`, `pin` or header `value` is refused
  at plan: NetBird reads `""` as "keep the one stored", and the state never matched it (#198).
- Composite import IDs separate their parts with `/` everywhere. `netbird_dns_record` takes
  `zone_id/record_id`; the `zone_id:record_id` of earlier versions is deprecated: it is accepted
  with a warning for one minor release and removed in the next (#209).
- `netbird_reverse_proxy_service`: a `host` on a `peer`, `host` or `domain` target fails the plan
  ("Host not used"), and the state holds the address NetBird uses. NetBird replaces that host
  with the address it looks up (the peer's NetBird IP, the network resource's address or domain)
  in every mode and also with `direct_upstream`, so a configured one was never used, but the
  state showed it as if it were. The request leaves it out. `subnet` targets keep their `host`.
  With `target_type` not known at plan time, a host no type takes fails the plan too: one a
  subnet target refuses in every mode the service may have, and `""` unless a cluster target
  could take it (an L4 service with `direct_upstream = true`). A host that `ignore_changes`
  keeps while the target changes gets a plan warning, and an in-place update looks up the address
  NetBird will use for the new target and stops before sending the update when it differs, or
  when the lookup fails (#51).

  Migration: remove `host` from `peer`, `host` and `domain` targets. The next refresh replaces
  the configured value in state with the looked-up address, and the plan shows no change. An
  update planned without a refresh plans the host as known after apply.
- `netbird_reverse_proxy_service`: `access_groups` keeps the order NetBird returns, which is the
  order it was sent in, so an import of a configuration whose groups do not sort plans nothing.
  A state with the same groups in another order keeps its order only while the record of
  NetBird's order backs it (#254). The data source still returns the list sorted (#76).
- Built against the NetBird client library v0.85.2 (was v0.85.0); the acceptance suite runs
  against a NetBird v0.85.2 server. The Management API spec is the same as in v0.85.0, and
  the provider is unchanged.
- `netbird_reverse_proxy_service`: the `targets` docs name a known limitation. A target that is
  a whole object not known yet, such as `targets = [var.target]` during `terraform validate`,
  fails validation with "Missing Configuration for Required Attribute" for `target_id`,
  `target_type`, `port` and `protocol`. terraform-plugin-framework v1.19.0 validates the
  attributes of an unknown list element as if they were null
  ([hashicorp/terraform-plugin-framework#1346](https://github.com/hashicorp/terraform-plugin-framework/issues/1346));
  setting the target attribute by attribute works. Passing a list as a whole
  (`targets = var.targets`) only helps while the list itself is unknown, not when it holds a
  target that is an unknown object (#143).
- The acceptance suite runs its tests in parallel, four at a time, which takes an acceptance job in
  CI from 14–18 minutes to 8–11 (#21). Tests that set an environment variable, write account-wide settings,
  change the fixture peers or check every object of a kind still run one at a time, before the
  others. `NB_E2E_SERIAL=1` runs every test serially.

### Fixed

- `netbird_account_settings`: an update no longer rewrites a `jwt_allow_groups` name NetBird holds
  in another Unicode form than NFC to its NFC bytes (#257). NetBird matches these names against a
  user's JWT group claim by their bytes, and Terraform and OpenTofu keep every string in NFC, so
  an update that kept such a name, unchanged or held by `ignore_changes` on its index or on the
  whole list, sent `caf\u00e9` for NetBird's `cafe\u0301`, and the user lost access. A write now
  never rewrites a name: a group name NetBird holds in another spelling keeps that spelling, and
  switching between two spellings of one name has to be done in NetBird. The state takes NetBird's
  names and order, and the provider records in the private state a digest of what it wrote.
  Planned names are matched to NetBird's by class, for an update and a create (as for a
  replacement), never by index: the names whose NFC is one string form a class, and NetBird's
  names of a class are sent for the planned ones when that is unambiguous, and refused otherwise:
  in one spelling when the plan lists no more names of the class than NetBird holds or lists
  them in that spelling's bytes (NetBird's `K` written as U+212A KELVIN SIGN with a plan of
  `["K", "K"]` is refused), in several spellings when the plan lists as many as NetBird holds. Names with a character assigned
  after Unicode 15.0, such as `dev\U000105D2\u0307`, with an unassigned character or with a long
  run of combining characters have an NFC that depends on the CLI's Unicode tables; they form one
  class, written only when the plan lists NetBird's names of it byte for byte, or, after a refresh
  by this provider version, those of the state, so that OpenTofu can keep such a name in its own
  spelling while other names change, and refused otherwise. After a refusal, rename or remove one
  of the names in NetBird. Without a trusted record, as after an apply by another provider version
  such as v0.2.0, a refresh reads NetBird's names and order, and an update without a refresh
  writes only when NetBird holds exactly the prior or the planned list, by bytes and positions,
  also with the list left out, and stops before the write otherwise; a reorder outside Terraform
  after a saved plan stops it too. The errors are resource-level and name indexes, never names;
  the other "Account settings changed after the plan" errors are resource-level as well. With
  OpenTofu 1.13 and a provider built with Go 1.26, an update of another setting no longer fails as
  changed after the plan for a name both normalize alike, but still stops, as not recorded, while
  NetBird holds a name whose normal form their Unicode tables disagree on. After v0.2.0 wrote the
  state, a plan without a refresh can take a name NetBird holds again in its original bytes for
  the one the state holds. A replacement writes the settings as planned, also over a change made
  after the plan.
- `netbird_account_settings`: the description now says that the settings are a singleton, so a
  create, also that of a replacement (`-replace`, a taint, `replace_triggered_by`), writes the
  planned settings over what NetBird holds at that moment, including a change made after the plan,
  while an update refuses in that case ("Account settings changed after the plan"); prefer an
  import followed by an update to a `-replace` (#262). Create cannot refuse such a change: the
  plugin framework does not pass the planned private state to Create, so it cannot tell what the
  plan was based on.
- `netbird_policy`: a rule's `sources` that list a group twice are refused ("Source group listed
  twice", naming the indexes, not the group): in the configuration at the plan, and in the final
  plan, after `ignore_changes`, before the write (the plan may warn). `ignore_changes` on one
  index of `sources` plans such a repeat when the group NetBird holds there is also configured at
  another index. NetBird reports a source group once, so such an apply wrote the policy and then
  ended with "Provider produced inconsistent result after apply". The schema's check of unique
  values is gone, as it printed the repeated ID in its message. A replacement (`-replace`,
  `replace_triggered_by`, a tainted policy) creates the policy from the configuration, so
  `ignore_changes` repeats no group in it; but a group whose ID is known only at the apply can
  turn out to repeat another, and then the replacement destroys the current policy before its
  create is refused. `lifecycle { create_before_destroy = true }` keeps the current policy in
  that case. `destinations` and `source_posture_checks` may repeat an ID, which NetBird keeps as
  given (#243).
- `netbird_policy`: a rule's `authorized_groups` local users are read in NetBird's order, so
  `ignore_changes` on one index of them keeps the user NetBird holds there after a change outside
  Terraform (#243). NetBird keeps the names of each group in the order given, repeats included,
  and returns that order on every read, but the read sorted them by their bytes whenever they
  differed from the state, and kept the state's order whenever they did not: with `["charlie",
  "alice"]` configured, index 0 ignored and the server changed to `["bob", "alice"]`, the plan
  proposed `["alice", "alice"]` and the update removed bob's access; a reorder outside Terraform
  from `["alice", "bob"]` to `["bob", "alice"]` stayed invisible, so `["alice", "carol"]` with
  index 0 ignored removed bob too. A refresh now reads the names exactly as NetBird holds them,
  byte for byte and in its order, which repeated refreshes keep, also for names NFC makes one, so
  an index names the user NetBird holds there. NetBird does not store an update that only reorders
  a group's names (Policy.Equal): the apply warns about it ("Order not stored", naming
  `rule[<index>].authorized_groups` without the group), the state keeps the configured order as
  the framework requires, and the next plan shows the reorder again until it is applied with a
  change of another attribute or the configuration uses NetBird's order. The private-state digest
  of the map (#234) now covers NetBird's order of the names, and an update compares NetBird's
  order with it by position, so a reorder made after the plan, also with `-refresh=false`, stops
  it ("Policy changed after the plan") without writing anything. The read after a write records
  the names only when NetBird holds exactly what was written, in order; the one exception is the
  group of an update that only reordered it, which may hold its previous order, and its rule is
  then not recorded, as no record backs a state in another order than NetBird's. A reorder by
  another client between the write and that read is not recorded either, so the next refresh reads
  NetBird's order. Terraform keeps these records across a provider version that does not know
  them, such as v0.2.0, which may change the state meanwhile, so the record also holds a digest of
  each rule's map as written to the state, by its bytes, written only while that map is NetBird's
  in its order. The records of a rule count only while the prior state holds that map, each key
  and name byte for byte or as the exact NFC, by the provider's Unicode tables, of the bytes
  NetBird holds at its place (Terraform keeps strings in NFC by its own tables). Otherwise the
  rule is not recorded: a refresh reads NetBird's order, and an update without a refresh stops
  ("Policy not recorded") unless its plan keeps the map while the state holds NetBird's map, which
  it then sends as NetBird holds it. Both parts are one versioned record under a new private-state
  key, so they always come from one writer; the keys of earlier builds are never read, and each
  save clears them. "Ambiguous authorized_groups keys in NetBird" now needs a key NetBird holds
  that the state lacks and that is not a vouched string, as a CLI only merges such keys; another
  number of names under one key is not taken for it. Known limitation: the binding takes a key or
  name only as NetBird's bytes or as their NFC by the provider's Unicode tables, so a provider and
  a CLI with different tables (the release builds use Go 1.26, Unicode 15; OpenTofu may use newer
  tables, Terraform older ones than a Go 1.27 build) cannot confirm the state of a rule whose map
  NetBird holds with a key or name the CLI normalizes into a third form: with an older provider
  than the CLI, one with a character that Unicode 16 or later composes or gave a combining class;
  with a newer one, such a character in a string the CLI changes for another reason too, such as a
  K written as U+212A KELVIN SIGN, or in a run of 30 or more combining characters. An update of
  that policy then stops with "Policy not recorded", also after a refresh, and writes nothing;
  only an update with `-refresh=false` whose record a build with the tables of the CLI wrote can
  still confirm the state, and it then sends NetBird's bytes. Correct the spelling in NetBird, or
  use a provider built with the Unicode tables of the CLI. The refusals for names NetBird holds in
  another form than the state (#234) stay; the data sources still sort the names by their bytes.
- The ID lists NetBird keeps in the order given, and a policy rule's `ports` and `port_ranges`,
  are read in NetBird's order unless the record of the last refresh or verified write (#242) backs
  the state's order (#243). The read kept the state's order whenever NetBird held the same
  elements, also after another client had reordered them, so an index under `ignore_changes` could
  name a foreign ID: with the state at `[A, B]`, NetBird reordered to `[B, A]` and a configuration
  `[A, C]` that ignores index 0, the apply wrote `[A, C]` and dropped B; with a state an earlier
  version wrote sorted, a configuration `[C, A]` ignoring index 0 planned `[A, A]`. Now the
  refresh reads NetBird's order, so the ignored index keeps the ID NetBird holds there. A reorder outside Terraform is therefore a
  change the next plan shows, and the apply writes the configuration's order. A state an earlier
  version wrote sorted refreshes to NetBird's order, and a configuration in that order plans
  nothing. This covers `netbird_setup_key` and `netbird_user` (`auto_groups`),
  `netbird_nameserver_group` (`groups`, `domains`), `netbird_dns_settings`
  (`disabled_management_groups`), `netbird_policy`, `netbird_group` (`resources`) and
  `netbird_agent_network_policy` (`source_groups`, `destination_provider_ids`, `guardrail_ids`).
  An update that only reorders a list is not stored by NetBird, and the apply warns ("Order not
  stored"): the state holds the configured order until the next refresh, which reads NetBird's,
  so the next plan shows the reorder again. Change the order together with another attribute to
  store it, or configure NetBird's order to clear the difference. `netbird_reverse_proxy_service`
  is not covered.
- The other lists NetBird keeps in the order given follow the same rule (#254): `netbird_route`
  (`groups`, `peer_groups`, `access_control_groups`, `domains`), `netbird_network_router`
  (`peer_groups`), `netbird_account_settings` (`ipv6_enabled_groups`, `peer_expose_groups`;
  `jwt_allow_groups` hold names and follow the rule of #257), `netbird_agent_network_budget_rule`
  (`target_groups`, `target_users`) and `netbird_reverse_proxy_service` (`access_groups`, a bearer
  auth's `distribution_groups`). They had no record of NetBird's order, so the read kept the
  state's order whenever NetBird held the same elements: with the state at `[A, B]`, NetBird
  reordered to `[B, A]` by another client and a configuration `[A, C]` that ignores index 0, the
  apply wrote `[A, C]` and dropped B, also with a state written by v0.2.0. The reverse proxy
  service's check of the whole service did not stop it, because the refresh records NetBird's
  order while the state keeps its own. Now each refresh, create and verified write records
  NetBird's order of these lists, a refresh reads NetBird's order when the record does not back
  the state's, and the update of a route, router, account settings or budget rule compares
  NetBird's order with the record by position, so a reorder after the plan stops it ("... changed
  after the plan"); the service's check already compares these lists by position; a service state
  without the record of the lists, which only a build between #205 and this change writes, is
  compared with the state instead, and an update without a refresh asks for one when the orders
  differ. An update that sends a router's `peer_groups` in another order than NetBird holds them,
  which NetBird does not store when nothing else changes, reads the router back and warns ("Order
  not stored") when NetBird kept the previous order; the next refresh reads NetBird's order, so
  the plan shows the reorder again. `network_traffic_logs_groups`, which a self-hosted server does
  not store, stays sorted.
- The record of NetBird's order of an ID list, of every resource above, is trusted only for the
  order the state held when it was written, and only when that is NetBird's order (#254).
  Terraform keeps the private state of a newer provider version through the refreshes and
  updates of an older one, so after a downgrade, an apply or refresh with the older version and
  an upgrade, the record described an order the state no longer held, and it was still taken
  for the state's: with the state written `[B, A]` by v0.2.0, the record at `[A, B]`, NetBird set
  back to `[A, B]` by another client and a configuration `[B, C]` that ignores index 0, the apply
  wrote `[B, C]` and dropped A, with or without a refresh. The same happened after "Order not
  stored", and after another client reordered a list between the provider's write and its read
  back. Now the record names the state's order by its exact bytes (or their NFC), and a record
  written where NetBird holds another order than the state, as after "Order not stored", never
  counts; a list without a record that counts is read in NetBird's order. An update from a plan
  without refresh asks for a refresh when NetBird's order differs from the state's or from the
  record's, byte by byte, so a record that cannot be matched with the state, as when Terraform's
  Unicode tables differ from the provider's, still stops an update after another client
  respelled an ID. A reverse proxy service's record of its lists is also trusted only while it
  agrees with the record of the service, which a build between #205 and this change refreshes on
  its own, and a saved plan whose request another client already applied in full is still
  applied (#205). A record that an unreleased build wrote in another format is treated as none.
- A value that the final plan lists twice in `netbird_route` (`groups`, `peer_groups`,
  `access_control_groups`, `domains`), `netbird_network_router` (`peer_groups`), `netbird_group`
  (`resources`), `netbird_agent_network_budget_rule` (`target_groups`, `target_users`),
  `netbird_account_settings` (`jwt_allow_groups`, `ipv6_enabled_groups`, `peer_expose_groups`)
  or `netbird_reverse_proxy_service` (`access_groups`, a bearer auth's `distribution_groups`) is
  refused before an update writes it ("Value listed twice", naming the indexes, not the value);
  the plan warns about it (#254). Since a refresh reads these lists in NetBird's order, `ignore_changes`
  on one index keeps the value NetBird holds there, and when the configuration lists that value
  at another index too, the plan repeats it in place of another one: with NetBird at `[A, B]`
  and a configuration `[B, A]` that ignores index 0, the apply wrote `[A, A]`, B was gone and the
  next plan was empty. Configuring the list in NetBird's order or dropping the index from
  `ignore_changes` avoids it. A repeat the state already holds as often, as after an import or a
  change in NetBird, still passes, so it does not block other updates; an ID a group holds with
  different types is in the state as often as NetBird holds it. A create, also that of a
  replacement, is not refused: Terraform creates from the configuration, without
  `ignore_changes`, so a value the configuration lists twice is created as given, as before, and
  the plan only warns that NetBird stores it so; a replacement of an object that holds a repeat
  therefore does not destroy it and then fail. "Order of peer_groups not stored" is no longer
  tied to `peer_groups`, so Terraform no longer prints that configuration line, with its IDs.
- `netbird_group`: `ignore_changes` on one index of `peers` keeps the peer the group holds there
  after a change outside Terraform, instead of planning the peer at another index twice (#243).
  NetBird keeps a group's peers as memberships and returns them in an order of its own, so the
  read sorted them whenever they differed from the state: with `[C, A]` configured, `peers[0]`
  ignored and the server changed to `[B, A]`, a refresh read `[A, B]`, the plan proposed `[A, A]`,
  and the apply ended with "Provider produced inconsistent result" after NetBird stored one
  membership. The read now keeps each peer at its index in the state while that index exists, and
  puts the other peers, sorted, at the indexes left, so a peer added, removed or deleted outside
  Terraform moves no peer that keeps its index; an import and the data sources still read the
  peers sorted. An update whose final plan lists a peer twice, as `ignore_changes` on one index
  can plan, now stops before the provider sends it, and the plan may warn: NetBird keeps one
  membership per peer. A create, also that of a replacement (`-replace`, a taint,
  `replace_triggered_by`), never refuses a peer listed twice (#264): it sends each peer once and
  keeps the configured list in the state, and its plan may warn; the next refresh reads one
  membership per peer, so the plan shows a difference until the configuration lists each peer
  once. Refusing the create destroyed the current group before the new one was refused, and
  failing its plan left the group deposed when the repeat was known only at apply with
  `create_before_destroy`, and failed a destroy of a tainted group. The warnings and the error
  name indexes, not the configuration line, which holds the peer IDs. Like the rules from #218,
  this checks the plan after `ignore_changes`, and a destroy and an import work as before. The
  check for changes after the plan compares the peers in any order, each as often as listed.
- `netbird_posture_check`: a create or an update with `geo_location_check.locations[*].city_name =
  ""` or with an IPv6 range in another spelling than NetBird's no longer ends with "Provider
  produced inconsistent result after apply" after NetBird stored the posture check (#244). NetBird
  leaves an empty city out when it answers, so an empty city now stops the apply before the
  provider sends a create or update, and the plan may warn, as an empty process path does (#227):
  leave the city out for the whole country. Like the rules from #218, this checks the plan after
  `ignore_changes`, so a city that `ignore_changes` keeps out of the request, a destroy, an import
  and `count = 0` work as before. NetBird returns each range in its canonical form, which for IPv6
  is lower case and compressed (`2001:0DB8:0000::/48` as `2001:db8::/48`); the read now keeps the
  configured spelling of a range the server holds in that form, index by index, so the next plan
  is empty, and an import reads the canonical form. The check for changes after the plan compares
  ranges as prefixes. IPv4 ranges round-trip as given: NetBird keeps host bits (`10.1.2.3/16`) and
  refuses leading zeros, which the plan already reports.
- `netbird_policy`: a `source_resource` or `destination_resource` whose `type` is left null stops
  the apply before writing such a policy, and the plan may warn about it (#238). The request sent
  it as `""`, which NetBird stored, so the apply ended with "Provider produced inconsistent
  result". Like the rules from #218, this checks the plan after `ignore_changes`, also for a type
  known only at apply: a type `ignore_changes` keeps out of the request, a destroy and an import
  work as before. The plan never fails on it, so for a `-replace` or `replace_triggered_by` the
  plan may not warn, and a replacement whose new policy has a null type destroys the current one
  before the create is refused; set `lifecycle { create_before_destroy = true }` to keep the
  current one. The plan also warns, without refusing it, about a `destination_resource` whose
  `type` is not one of `domain`, `host`, `peer` and `subnet`, the types NetBird knows: NetBird
  stores this type without checking it. A destination with an unknown type can work by network
  resource ID, but may be ignored, including when another policy selects the same resource. Set
  the resource's actual type; a future NetBird version may reject an unknown type. It warns as
  well about a `source_resource` whose `type` is not `peer`: NetBird uses a source resource only
  as a peer, and for another type looks the source up in the rule's source groups, which such a
  rule has none of.
- `netbird_nameserver_group`: a `nameservers[*].ns_type` other than `udp`, the only type NetBird
  supports, in any case, stops the apply before writing such a nameserver group, instead of
  NetBird refusing the request, and the plan may warn about it. NetBird reads the type regardless
  of case and answers `udp`, so `UDP` or `Udp` ended the apply with "Provider produced
  inconsistent result"; the request now sends `udp`, and the state keeps the configured spelling.
  Like the rules from #218, this checks the plan after `ignore_changes`: a group whose type
  `ignore_changes` keeps out of the request, a destroy and an import work as before. The plan
  never fails on it, so for a `-replace` or `replace_triggered_by` the plan may not warn, and a
  replacement whose new group has another type destroys the current one before the create is
  refused, as it did before with NetBird refusing the create; set
  `lifecycle { create_before_destroy = true }` (with a new `name`, as NetBird refuses two groups
  with one name) to keep the current one. A new check compares the values of every enum in
  NetBird's API spec with what the provider accepts, and found this one (#211).
- `netbird_posture_check`: processes, locations, ranges and CA certificates are read in exactly
  the order NetBird holds them. NetBird stores these lists in the order it was given, but the read
  sorted them whenever they differed from the state, so `ignore_changes` on one element
  (`process_check[0].linux_path`) took another element's value after a change outside
  Terraform: a refresh planned an update, a dependent `replace_triggered_by` fired, and the apply
  sent the other element twice, losing the changed one. Now an index names the element the server
  holds there, also with duplicates, inserts and removals, after a refresh, an import and a write
  alike. A reorder outside Terraform is therefore a change the next plan shows, and the apply
  writes the configuration's order. With `ignore_changes` on an index, Terraform keeps the
  position, not the element: a configuration `[A, C]` with index 0 ignored plans `[C, C]` after
  the server reordered the list to `[C, A]`, and a configuration changed to `[C, A]` plans
  nothing. A state sorted by an earlier version refreshes to the server's order, so a
  configuration in that order plans nothing. The data sources still report the lists sorted.
  The check for changes after the plan compares each of these lists with the plan position by
  position, ranges and CA certificates included, also where the plan adds or removes the block:
  a saved plan applies when every index holds the value the plan was made from or the planned
  one, and stops when an index holds neither, as after a reorder or a third value on the
  server (#237).

- `netbird_agent_network_guardrail` and `netbird_reverse_proxy_service`: `model_allowlist.models`
  and the `access_restrictions` lists (`allowed_cidrs`, `blocked_cidrs`, `allowed_countries`,
  `blocked_countries`) are read in exactly the order NetBird holds them (#243). NetBird stores
  these lists in the order it was given, also a reorder only, but the read sorted them whenever
  they differed from the state, so with `ignore_changes` on one index an entry changed outside
  Terraform moved to another index, and the next plan wrote a neighbour's value over it. Now an
  index names the entry NetBird holds there, after a refresh, an import and a write alike. A
  reorder outside Terraform is therefore a change the next plan shows, and the apply writes the
  configuration's order. With `ignore_changes` on an index, Terraform keeps the position, not the
  entry: a configuration `[A, C]` with index 0 ignored plans `[C, C]` after the server reordered
  the list to `[C, A]`, and a configuration changed to `[C, A]` plans nothing. A state sorted by
  an earlier version refreshes to the server's order, so a configuration in that order plans
  nothing, and one in another order plans the reorder. The data sources still report the lists
  sorted. The check for changes after the plan compares the models with the plan position by
  position: a saved plan applies when every index holds the value the plan was made from or the
  planned one, so also when another client has already made the planned reorder, and stops when
  an index holds neither, as after another reorder or a third value. The service's access
  restrictions stay under its stricter check, which applies only when the whole service is still
  as last read or already as planned.

- `netbird_policy`: a rule's `ports` and `port_ranges` follow the rule of the policy's ID lists
  (#242), as NetBird keeps them in the order given too (#243). The read sorted them whenever they
  held other elements than the state, so after an import a configuration in an order that does not
  sort planned an update NetBird then skipped, and after a change outside Terraform an index under
  `ignore_changes` could name another port. Now a state with the same elements keeps its order
  while the record below backs it (#243), and otherwise, as after an import or a change in
  NetBird, the lists are read in NetBird's order; the data sources still sort them. Each refresh,
  create and write records NetBird's order of both lists, a range as its bounds, and an update
  compares it with the record by position, so a reorder after the plan stops the update ("...
  changed after the plan") instead of a saved plan writing the element kept by `ignore_changes`
  over another one. NetBird does not store an update that only reorders them (`Policy.Equal`); the
  apply warns about it ("Order not stored"), as for the ID lists, and changing another attribute
  in the same apply stores the new order.

- `netbird_group`: an update no longer rewrites the type of a network resource that NetBird holds
  in the group more than once with different types (#239). NetBird accepts such a group, and the
  update sent one type per ID, so changing only the name turned a `host` and a `domain` entry into
  two of one type, with a clean plan afterwards. When `resources` lists such an ID as many times as
  NetBird holds it, or is not configured, the update sends the typed entries NetBird holds; a
  `resources` without the ID removes it. Any other count is refused before anything is written;
  the provider omits the ID from this diagnostic. List resources (#210) list such a network resource ID in the group's
  `resources` as many times as NetBird holds it, so a generated configuration keeps the types too.
  Looking up the type of a newly listed network resource no longer replaces the type of an entry
  the group holds already, duplicated or not.
- `netbird_posture_check`: a `process_check` path that is `""` in the final plan is refused before
  the write, and the plan may warn about it; leave the path out for no path. NetBird stores a
  path as a string and reports `""` for a path left out as well, so `""` next to another path
  ended with "Provider produced inconsistent result after apply". Like the rules from #218, this
  checks the plan after `ignore_changes`: a `""` that `ignore_changes` keeps out of the request,
  a destroy, an import and `count = 0` work as before. A location in `geo_location_check.locations` that is a whole object not known yet
  (`locations = [terraform_data.x.output]`) still fails validation with "Missing Configuration
  for Required Attribute" for `country_code`
  ([hashicorp/terraform-plugin-framework#1346](https://github.com/hashicorp/terraform-plugin-framework/issues/1346));
  the `locations` docs name it, and setting the location attribute by attribute works (#227).
- `netbird_posture_check`: the apply stops before writing what NetBird's validation refuses,
  instead of NetBird refusing the request, and the plan may warn about it (#218): a posture check
  without any check, a present `netbird_version_check` without `min_version`, an
  `os_version_check` without an OS, a `geo_location_check` without `action` or `locations`, a
  `peer_network_range_check` without `action` or `ranges`, a `process_check` without a path
  (`""` counts as none), a version NetBird does not parse (such as `"bad!1"`) and a range that is
  not a CIDR range (such as `""`). The rules check the planned object, after `ignore_changes`: a
  check or a field left to the state with `ignore_changes` keeps working, also for import and
  `count = 0`. They never fail the plan, because Terraform plans a `-replace` or
  `replace_triggered_by` first as an update, and the refresh before `terraform destroy` may plan
  a create for a replaced, tainted, deleted or not yet imported posture check; the provider cannot
  tell either from a real update or create. So a replacement and a destroy are never blocked by
  them. For a replacement, Terraform may show only the diagnostics of the update it plans first,
  so there may be no warning, and a replacement whose new posture check NetBird would refuse (a
  check left to `ignore_changes` and removed from the configuration) destroys the current one
  before the create is refused. This was so before as well, with NetBird refusing the create;
  set `lifecycle { create_before_destroy = true }` on a posture check whose configuration relies
  on `ignore_changes`, and the current one stays; NetBird refuses two posture checks with one
  name, so a replacement then also needs a new `name`. A value known only at apply passes. The
  attributes stay optional in the schema. The messages, and the schema's existing checks of the
  versions, `country_code` and `action`, name the attribute (and the allowed values), not the
  value given, which may be sensitive. As before, `ca_certificates` in `certificate_check` is
  checked on the configuration, so `certificate_check {}` fails every plan, also with
  `ignore_changes` or `count = 0`.

- `netbird_policy`: an update no longer rewrites a local user name or a group key of a
  netbird-ssh rule's `authorized_groups` that NetBird holds in another Unicode form than NFC,
  such as one set outside Terraform with U+212A KELVIN SIGN. NetBird matches the name against
  the peers' local accounts by its bytes, while Terraform holds strings in NFC, so even a
  description-only change sent the NFC spelling and NetBird then matched another account,
  without any plan showing it. An update whose plan keeps a rule's map (left out, ignored, or
  configured as the state holds it) now sends the map NetBird holds, keys and names byte for
  byte, never the state's. An update that changes the map stops before writing anything while
  NetBird holds a key or a name the provider cannot vouch Terraform holds with the same bytes
  ("Local user name not representable"): one not in NFC, one with characters newer than the
  provider's Unicode tables, or one with a run of 30 or more combining characters, whose normal
  form depends on the Unicode version. Correct the spelling in NetBird. Removing the whole map
  with `authorized_groups = {}` also works, but an enabled rule without a map lets every active
  NetBird user log in as any local user, so set `enabled = false` on the rule in the same apply
  and restore it with the new map in the next. Terraform and the
  provider may normalize with different Unicode tables, as each follows the Go version it is
  built with. An update whose plan keeps the map also stops before writing when the state holds
  fewer keys than NetBird ("Ambiguous authorized_groups keys in NetBird"): Terraform took two of
  NetBird's keys for one, so the state cannot stand for the map NetBird keeps. A create or an
  update stops before writing a key not in NFC by the provider's tables ("ID not in Unicode
  normal form C"), which NetBird stored before, so the result and every refresh after it failed;
  that includes a key NetBird holds that the update would send as it is, which has to be
  corrected in NetBird. The plan warns about a planned key of that kind without failing, as
  Terraform also plans the create of a replacement and the refresh before a destroy with it: a
  replacement (`-replace`, `replace_triggered_by`) whose new policy has such a key deletes the
  current policy before its create is refused, unless `lifecycle { create_before_destroy = true }`
  is set. An update that keeps the map, and that NetBird answers with the map it sent, returns
  the planned map, so a plan made by a CLI with other Unicode tables than the one that wrote the
  state, without a refresh, no longer ends with "Provider produced inconsistent result after
  apply". A refresh, also an import's, warns about such a map, and reads the names as
  NetBird holds them, so a change of spelling on the server shows wherever Terraform tells the
  spellings apart, in NetBird's order (#243); a data source sorts them by their bytes as
  before. An update compares the map NetBird holds with the one the refresh read,
  recorded as digests in the private state, by its bytes, and stops when it changed after the
  plan ("Policy changed after the plan"); for a rule that has or had a map, a state written by an
  older version needs one refresh first ("Policy not recorded"). The provider's diagnostics name
  the rule and never a name or a key. With them, Terraform prints the line that declares the
  resource, which in a single-line `.tf.json` file is the whole configuration, `sensitive()`
  values included. The other strings of a policy that NetBird matches by their bytes are IDs,
  which were already checked (#232).
- `netbird_reverse_proxy_service`: `auth = { header_auths = [] }` and a bearer's
  `distribution_groups = []` no longer end with "Provider produced inconsistent result after
  apply" or a plan that never settles. NetBird stores no empty list and answers without them, and
  the state keeps the configured `[]`. A country code in `allowed_countries` or
  `blocked_countries` that is not in upper case (`us`) is refused at plan: NetBird stores it
  upper-cased, so the apply ended with an inconsistent result. Write `US` (#222).
- `netbird_setup_key`: `usage_limit` and `used_times` hold the full 64-bit value NetBird keeps,
  in the resource and in the `netbird_setup_key` and `netbird_setup_keys` data sources. A limit
  above 2147483647 was refused at plan, and one set outside Terraform was read as a negative
  number. The ephemeral `netbird_setup_key` accepts such a limit too. In a 32-bit build of the
  provider (`386`, `arm`), whose API client holds 32-bit integers, a limit outside the 32-bit
  range is refused at plan instead of wrapping (#228).
- `netbird_reverse_proxy_service`: the last spurious diffs from reading targets back are gone.
  Targets that share a peer, port, protocol and path keep their configured duration spelling
  (`2m` for NetBird's `2m0s`) where they mean what the server has, so a plan no longer shows a
  diff on every run (#137).
- `netbird_reverse_proxy_service`: a disabled header auth, password or PIN method carries no
  secret, which NetBird would store in plaintext. A header auth with attributes not known until
  apply, `value_wo` included, no longer fails validation with a value conversion error. A header
  auth element unknown as a whole (such as `header_auths = [terraform_data.x.output]`) still
  fails with "Missing Configuration for Required Attribute"
  ([hashicorp/terraform-plugin-framework#1346](https://github.com/hashicorp/terraform-plugin-framework/issues/1346));
  set the element attribute by attribute. Before writing, the apply refuses an update when
  header auth names repeat on the server, also when they differ only in Unicode form. An update
  sends the name of each disabled header auth as NetBird answered it (the state holds it in NFC),
  so one set outside Terraform in another Unicode form, such as with U+212A KELVIN SIGN, is no
  longer renamed; when two names on the server share the NFC form of a planned one, the update
  stops with "Header name not representable". An enabled header auth sends its planned name, as
  NetBird refuses an enabled name that is not an HTTP token. Refresh and the state after an update
  match NetBird's rows with the state's by that NFC form, so such a header auth keeps its value
  and version.
  `header_auths = []` stays `[]` once NetBird holds none, instead of failing the apply with an
  inconsistent result (#198).
- The check for changes after the plan compares whether a nested object, map or list of objects
  is there at all before it compares its members. An account's `dashboard_features` left out and
  set to `{}` on the server after the plan (an object whose only member is null) passed the
  check, and the apply ended with "Provider produced inconsistent result after apply"; it now
  stops before writing anything (#43).
- `netbird_setup_key`: `last_used` and `used_times`, which the server changes on its own, are
  known after apply in an update plan instead of keeping the state's values. A peer enrolling
  with the key between the plan and the apply (of a revocation, say) ended the apply with
  "Provider produced inconsistent result after apply" (#43). `last_used` of `netbird_token` and
  `netbird_reverse_proxy_token` follows the same rule.
- `netbird_agent_network_provider`: `extra_values = {}` no longer ends the apply with "Provider
  produced inconsistent result after apply" (#206). NetBird stores an empty map as no map; the
  provider now keeps a planned or stored `{}` as `{}`, as it already does for a rule's
  `authorized_groups` and a target's `custom_headers`, and an import reads null. A value NetBird
  would trim or drop (empty, or with leading or trailing whitespace) is refused at plan time
  instead of being read back changed.
- IDs that are not in Unicode normal form C (NFC) are refused instead of reaching the state
  altered. Terraform keeps every string in NFC, so a user ID from an identity provider or an
  integration group ID in another form became another ID, which could refer to no object or to
  another one. Every state a resource or data source returns is checked once, at the provider's
  server: an ID attribute (`id`, `user_id`, `auto_groups`, `groups`, `sources`, `peer`, the keys
  of `authorized_groups`, ...) holding a string that is not NFC fails with "ID not in Unicode
  normal form C", naming the attribute but not the ID; nothing of the refused result is kept (a
  refused create leaves the object in NetBird and out of the state, a refused update or refresh
  leaves the state as it was). The attributes
  that hold IDs are declared per schema path. Objects a list read skips are not checked. The
  provider documentation describes the limitation and how to stop managing such an object
  (`terraform state rm` and a cleanup in NetBird) (#117).
- `netbird_agent_network_provider`: `models` refuses a repeated `id` at plan time (#200). NetBird
  accepts the list but routes and prices only the first model with an id, so the others had no
  effect, and a repeated id listed in an order the provider does not sort into ended the apply
  with "Provider produced inconsistent result after apply".
- `netbird_agent_network_provider`: `models` is an ordered list. NetBird keeps the order it is
  sent and uses it: the first model per id, and per pricing key (ids compared after a Bedrock
  ARN, geography prefix or version suffix, or a Vertex `@version`, is stripped), wins. The state
  now holds the models in the server's order instead of sorting them, and the check for changes
  after the plan compares them by index, every element: models swapped or changed on the server
  after the plan, also under `ignore_changes`, stop the update instead of being written back
  (#200).

  **Upgrading:** where the server holds the models in another order than the configuration (or
  than the sorted state of earlier versions), the first plan after the upgrade proposes to
  reorder them, and applying it can change which entry NetBird uses and so the effective rate.
  Review that plan; to keep the current pricing, reorder `models` in the configuration to match
  the server's order (the order the plan shows as prior), or leave `models` out, before applying.
- `netbird_agent_network_provider`: `models` left out of the configuration keep what the server
  has. Before, every plan showed them as known after apply, and any update sent no list, which
  NetBird reads as empty, so it deleted all models, for instance after an import or a rename
  (#200). An update now sends the list as read before it, and stops if any of it changed after
  the plan.
- `netbird_agent_network_provider` and `netbird_policy` (and their data sources): a read that
  finds two `extra_values` or `authorized_groups` keys differing only in Unicode normalization
  (a precomposed and a decomposed accent) fails with an error naming the attribute (#200).
  NetBird stores keys as written, but Terraform holds strings in normal form C, so the state could
  keep only one of the two, and which one depended on map order.
- An in-place update no longer overwrites a change made on the server after the plan, or ends
  with "Provider produced inconsistent result after apply" after writing: it reads the object
  first and stops, writing nothing, when a value the server holds is neither the one the plan was
  made from nor the planned one ("... changed after the plan"; run plan again). That holds for
  values the plan keeps and for ones it changes: a plan from A to B stops when the server holds C
  by then, and applies when it holds A or B. Nested values are compared value by value (a
  nameserver's port, a policy rule's `enabled`, a map key by key), list elements by their ID where
  it is unique and as a multiset where IDs repeat, strings everywhere (map keys and list elements
  too) after Unicode normalization, numbers at the precision the attribute holds, and a null value
  is a baseline like any other. Two entries that differ only in Unicode form cannot be told apart
  and stop the update. The error names the changed attributes (a map as a whole), never their
  values or keys. This covers `netbird_account_settings` (all settings, not
  only `pq_mlkem_mode`), the `netbird_agent_network_*` resources, `netbird_dns_record`,
  `netbird_dns_settings`, `netbird_dns_zone`, `netbird_group`, `netbird_identity_provider`,
  `netbird_nameserver_group`, `netbird_network`, `netbird_network_resource`,
  `netbird_network_router`, `netbird_policy` (its rules included), `netbird_posture_check`,
  `netbird_route`, `netbird_scim` and `netbird_setup_key`, with one read before the write where
  there was none; `netbird_peer` and `netbird_user` keep their checks under the same rule. A plan
  that changes a peer's name, addresses or flags, or a user's settings, now stops too when the
  server holds a third value: a peer whose address the same apply moves through a new account
  range needs a second apply, and the error says that NetBird moved the address. Every refusal
  says that the change can come from another resource in the same apply and to plan and apply
  again. An Agent Network settings update whose gateway was released after
  the plan asks for a new plan. The NetBird API has no conditional updates, so a change made
  while an apply is writing is still not detected (#74).
- The check for a change made on the server after the plan compares IDs on their bytes, while
  it compares other strings in Unicode normal form C: NetBird keeps an ID as it was given, so one
  changed to another Unicode form names another object, and the update would have put the old
  one back. Each ID is compared on its own, at the element it belongs to, so a plan applied in
  part elsewhere cannot hide one. This covers every attribute the provider declares as holding
  IDs, in every resource that runs the check, `netbird_user` and `netbird_account_settings`
  included (#204).
- `netbird_reverse_proxy_service`: an in-place update stops before writing when the service
  changed on the server after the plan. The rule is strict and compares NetBird's own answers,
  not the resource's state: the live service must still be the one recorded when the plan's
  state was written, exactly (every field byte by byte, every list in NetBird's order, the real
  listen port, durations as NetBird spells them), or it must already be what the update sends,
  in which case it writes nothing new. What the update sends is compared in the shape NetBird
  stores and answers with (empty lists, `link_auth` and option defaults left out). A field the
  update leaves to NetBird (an `access_action` left out) or sends in another spelling than
  NetBird answers with (`2m` for `2m0s`) does not count as already sent. Anything else, a change that matches the plan only in part included,
  refuses the update with "Reverse proxy service changed after the plan", which lists the changed
  fields by path and never their values; a new plan starts from the service as it is. The
  provider records the service in its private state on every refresh, create and update (one
  more read of the service after each write). After a write it records the service only when
  the read back is what the write stores; otherwise someone else changed it in the meantime, and
  the apply warns with "Reverse proxy service changed while it was written" and keeps no record,
  so the next update needs a plan with refresh, which shows the change; a refresh also warns about a value NetBird holds in
  another Unicode form ("Value not in Unicode normal form C"), which the next update writes in
  the configured form. A state without the record (written by an older provider version) and a
  plan made with `-refresh=false` refuse with "Reverse proxy service not recorded": plan again
  with refresh, which records it. Never compared: the auth secrets NetBird answers with `""`,
  and what the server computes and the update does not send (`id`, `meta`, `proxy_cluster`,
  `terminated`, the host NetBird looks up for a `peer`, `host` or `domain` target). The error for
  a changed `private` or `access_groups` no longer shows their values (#204).
- `netbird_setup_key`: a key created with `revoked = true` is revoked. NetBird ignores `revoked`
  on create, so the apply failed with "Provider produced inconsistent result" and left the key
  unrevoked and usable. The provider now revokes the key with an update right after
  creating it, built from a fresh read of the key so that a group assigned in between stays. If
  that update fails, the key is read back: revoked, the apply succeeds; not revoked, the state
  records the usable key, the apply fails, and the next apply replaces it; and if the read fails
  too, both errors are reported, the state records the key as not revoked, and the next apply
  replaces it (#192).
- An ID that is empty or blank is no longer sent in a request path. Interpolated into a path such
  as `/api/networks//resources`, it let NetBird's router redirect the request to another endpoint,
  an account-wide list say, whose answer the provider then read as the object's. The API client
  now refuses any request whose path has an empty or blank segment before sending it, for every
  resource and data source (#69).
- `netbird_reverse_proxy_service`: `-replace` and `replace_triggered_by` no longer stop when
  `ignore_changes = [private]` keeps a private service's `private = true` while the new service
  is public, for example on "Bypass not allowed on a private service" or "Access groups
  required". On the first plan, against the current service, what only a private service
  refuses is now a warning when the current service is private too, and a private replacement's
  create plan refuses it before anything is deleted. A `private = true` the current service
  does not have, and every problem of a new private service, stay plan errors. An in-place
  update checks the private service it would send before sending it: HTTP mode, access groups
  (a blank ID too, unless `access_groups` is left out of an already private service), and no
  bearer auth (#160).
- `netbird_reverse_proxy_service`: a new service whose `mode` is not known at plan time fails the
  plan with "No mode accepts this service" when every mode refuses its known settings, for
  example a subnet host with an IPv6 zone (refused by HTTP) together with `access_action =
  "block"` (refused by TCP, UDP and TLS). Such a create used to fail at apply, after a replacement
  had deleted the current service. The check for each mode is the one the plan runs when it
  knows the mode (#160).
- `netbird_reverse_proxy_service`: every create refusal of NetBird v0.85.2 that depends on the
  configuration alone now fails the plan; the apply used to fail, for a replacement after the
  current service was deleted. New checks: custom headers (`Host`, hop-by-hop headers, headers
  the proxy sets, invalid or too long names, values over 4096 bytes or with line breaks, names
  that differ only in case, more than 16), `request_timeout` and `session_idle_timeout` that are
  not a Go duration or are negative, `name` over 255 bytes, enabled `header_auths` with a
  refused header name, a value over 4096 bytes or, on a new service, an empty value, and
  `access_restrictions` with more than 200 CIDRs or 50 countries per list, a CIDR that is not a
  prefix or has host bits set, or a country code that is not 2 bytes, also once upper-cased as
  NetBird does (`"ı"` becomes `"I"`). A null element in any list or map of the resource
  (`targets`, `access_groups`, `access_restrictions`, `header_auths`, `distribution_groups`,
  `custom_headers`) fails the plan too; the request cannot carry it. The custom headers are
  checked as configured, so `ignore_changes` on one header no longer makes a valid replacement
  fail, and an in-place update checks the headers it would send before sending them (#160).
- A list, set or map attribute with a null element, such as `auto_groups = ["g1", null]` or
  `extra_values = { review = null }`, is refused while planning in every resource (account
  settings, Agent Network guardrail, policy and provider, DNS settings, group, nameserver group,
  network router, policy, including a null inside a list of `authorized_groups`, posture check,
  route, setup key), nested ones included, and in the filters of `netbird_peers`. Element
  validators skip nulls, so such a value reached the apply, where it failed or was sent with the
  element dropped; when another change replaced the object, the old one (a setup key, say) was
  deleted first and lost. A value left out or holding values known only at apply is still
  accepted. A unit test walks every resource and data source schema so that a new collection
  attribute cannot leave the check out (#185).
- `netbird_route` (`groups`, `peer_groups`, `access_control_groups`, `domains`),
  `netbird_network_router` (`peer_groups`) and `netbird_account_settings` (`jwt_allow_groups`,
  `ipv6_enabled_groups`, `peer_expose_groups`) plan nothing after an import of a configuration that
  lists them in an order that does not sort. NetBird keeps these lists in the order it was given,
  and the resources now read them in that order when the state holds no list with the same
  elements, as after an import; a state that does keeps its order only while the record of
  NetBird's order backs it, and otherwise, sorted by an earlier version included, refreshes to
  NetBird's order (#254). The data sources still return these lists sorted. One exception is NetBird's: a change
  of a network router's `peer_groups` order alone is not stored by NetBird, which compares the
  groups ignoring their order and skips the write; the state holds the new order until the next
  refresh, which, as an import, reads the server's, and the apply reads the router back and warns when this happened
  (#76).
- The other ID lists NetBird keeps in the order it was given plan nothing after an import of a
  configuration that lists them in an order that does not sort, as the lists above:
  `netbird_setup_key` and `netbird_user` (`auto_groups`), `netbird_nameserver_group` (`groups`,
  `domains`), `netbird_policy` (`source_posture_checks`, a rule's `sources` and `destinations`),
  `netbird_group` (`resources`), `netbird_agent_network_policy` (`source_groups`,
  `destination_provider_ids`, `guardrail_ids`) and `netbird_reverse_proxy_service` (a bearer
  auth's `distribution_groups`). `netbird_dns_settings` cannot be imported; its
  `disabled_management_groups` are read in NetBird's order as well when the state holds no list
  with the same elements, such as after a change made in NetBird. A state with the same elements
  in another order keeps it only while the record below backs it (#243), as a bearer auth's
  `distribution_groups` do since #254. The data
  sources still return these lists sorted. Matching a stored or planned list compares strings in
  Unicode normal form C and keeps the server's spelling, also for the lists that stay sorted.
  NetBird stores no change of order alone of a policy's or a group's lists, as for a router: the
  apply reads the object back and, when NetBird still holds the previous order of a list the
  update reordered, warns once per resource ("Order not stored: <resource type> <attributes>",
  naming the attributes without their IDs). Changing another attribute in the same apply stores
  the new order. Since a plan without a refresh cannot show a reorder made in NetBird, a
  refresh, a create and a write record NetBird's order of each of these lists as digests in the
  private state, and an update compares NetBird's order with the record by position before it
  writes: a reorder made after the plan, which the state cannot show, stops the update ("...
  changed after the plan") instead of being overwritten, as with `ignore_changes` on one index of
  the list. Unlike other values, such a list stops the update also when NetBird already holds the
  planned list by then (a plan from A to B with B on the server), writing nothing. The next plan
  shows no change, or, when the state holds the same IDs in another order than NetBird, one update
  of the order. A key created with `revoked = true` records the order the revoking update
  answered, or the read back when its answer is lost, so a later update without a refresh is not
  refused, unless NetBird holds the groups in another order than the state (#254). A state written by an older version has no record; with `-refresh=false` the update
  compares NetBird's order with the state and asks for a refresh when they differ ("... not
  recorded"). The reverse proxy service's record of the whole service (#205) does this already. A
  group's `peers` stay sorted: NetBird returns them in an order of its own, so a configuration
  that lists them in another order plans one update after an import, which changes nothing in
  NetBird (#76).
- `netbird_policy`: `source_posture_checks = []` on a policy that had none no longer plans the
  same update after every apply. The server takes an update that only changes the list from none
  to `[]` as no change, writes nothing and keeps reporting null; a planned or stored `[]` now
  stays (#177).
- `netbird_policy`: an ID in a rule's `sources` or `destinations`, or in `source_posture_checks`,
  that names no group or posture check fails the apply with an error on that attribute that names
  it, instead of "Provider produced inconsistent result after apply". The server stores the policy
  without such IDs; the state takes what it stored, in the configured order, so a failed create is
  tracked (tainted) and a failed update plans the change again (#171).
- `netbird_policy`: a null element in `source_posture_checks` or a rule's `ports` is refused at plan
  time. It used to reach the request, which then left out the list's other elements (#171).
- `netbird_peer`: a new `id` that adopts another peer no longer ends with "Provider produced
  inconsistent result after apply" when the peers differ in an attribute left out of the
  configuration (`name`, `ipv6`, `ssh_enabled`, `login_expiration_enabled`,
  `inactivity_expiration_enabled`, `approval_required`). The plan kept the previous peer's values;
  now those attributes are known after apply and take the new peer's values, so they no longer
  have to be set or the peer adopted from scratch. Plans that keep the `id` are unchanged. An
  attribute in `ignore_changes` still plans the previous peer's value; when that value differs from
  the configured one or, if the attribute is left out, from the new peer's, the apply refuses
  before it writes anything, instead of carrying it over to the new peer (#170).
- `netbird_reverse_proxy_service`: `-replace` and `replace_triggered_by` no longer stop on a
  target access action check when `ignore_changes` keeps a target's `access_action` or `path`
  that the new target does not fit: "Path not usable with an access action", "Duplicate target
  path" and "Bypass not allowed on a private service". On the first plan, against the current
  service, such a problem is now a warning when it depends on an `access_action` or `path` that
  the current target at the same index has, and the new service's create plan refuses what
  still applies (#147).
- `netbird_reverse_proxy_service`: the same for a stored `http` mode that `ignore_changes = [mode]`
  keeps while the configuration replaces the service with an L4 one: a host problem only HTTP
  has (an IPv6 zone in a subnet host, a loopback direct upstream of a subnet
  target) is a warning on the first plan, as it already was for a stored L4 mode. A host problem
  stays an error only when every mode refuses it whatever the kept target values are. A private
  service is HTTP only, so with `private = true` configured every check of the mode treats the
  service as HTTP, also when the mode is not known at plan time (#148).
- `netbird_reverse_proxy_service`: in both cases, an in-place update with such a problem gets the
  warning instead of the plan error, and its apply stops before sending the update, now also for
  every access action problem of the request, which the server would refuse quoting the path.
  With `mode` left out, a stored HTTP mode is the new service's too and its problems stay errors
  (#147, #148).
- `netbird_policy`: a rule with the same group twice in `sources` is refused at plan time. The
  server stores the list as sent but reports each source group once, so the apply failed with an
  inconsistent result. A group listed twice in `destinations` is reported as stored and stays
  accepted (#163).
- `netbird_policy`: a rule with `ports = []` or `port_ranges = []` no longer fails the apply
  with an inconsistent result. The server stores an empty list as no ports and leaves it out of
  the response; an empty value now keeps the planned or stored spelling (`[]` or none), as empty
  descriptions do. Without one, on import and in the data source, it reads as none, so a
  configuration with `[]` plans one update in place after an import, as one with an empty
  `description` does (#59).
- `netbird_account_settings` resource and data source: reading an account when the Management API
  response omits `extra` no longer panics. The extra settings read as off and
  `user_email_mapping_enabled` as null (#124; upstream
  [#289](https://github.com/netbirdio/terraform-provider-netbird/pull/289) by Brad Ison). An update
  of such an account sends no `extra` unless the configuration sets one of the extra settings, so
  it does not write the integration-owned ones, and `user_email_mapping_enabled` left out of the
  configuration is known after apply while it is null.
- `netbird_peer`: `approval_required` no longer ends an apply with "Provider produced inconsistent
  result after apply" when the peer does not end with the planned value. NetBird does not revoke a
  peer's approval through `approval_required = true` (and the self-hosted Community server treats
  every peer as approved), so an apply that sets `true` on a peer the server reports as approved
  now fails before it changes anything. The server evaluates approval again whenever it reports a
  peer, so an apply whose result differs from the plan fails, also when nothing had to be sent; on
  an update the state keeps what the server reported, and a failed adoption keeps managing the
  previous peer or saves nothing. The attribute's description in the resource and the `netbird_peer` data source says
  what it reports and that peer approval is available on NetBird Cloud and licensed self-hosted
  Enterprise; in `netbird_peers` it is described as the selector it is (#75).
- `netbird_token` data source: `user_id` keeps the configured owner of the token. It used to read
  the user who created the token, which differs for a token one user creates for another, such as
  for a service user, and is now `created_by` (#101).

### Security

- A NetBird error message that repeats a secret the request sent is replaced by a fixed text
  naming the HTTP status: the identity provider client secret, the Agent Network API key (stored
  or write-only), and a reverse proxy service's password, pin, header auth values and custom
  header values, from four characters on. Before, a server echoing the submitted value in a 400
  put it into the diagnostic (#67).
- Resources and data sources no longer quote an error's text in their diagnostics unless the
  provider controls it: the API client's errors, NetBird's error answers, and the provider's own
  messages. An answer the client library cannot decode, such as a timestamp of an unexpected form,
  is reported as unreadable without the value, which a server or a gateway may have filled with a
  credential or a signed URL; other unknown errors are reported by a fixed text too. The reason
  NetBird gives for withholding a peer's approval is still shown, after the same check as
  NetBird's error messages: control characters removed, and left out when it repeats a configured
  secret or is overlong (#176).
- Provider: no redirect away from the Management API's scheme, host and port is followed, for any
  request. Go's HTTP client sent the token along to the same host on another port, to a subdomain,
  and from HTTPS to plain HTTP (#157).
- Provider: errors of Management API requests no longer quote the request or the server's answer
  verbatim. A transport error names the failure (refused, timed out, untrusted certificate, ...)
  instead of Go's message with the URL, which can hold a password or a signed query. Only an answer
  in NetBird's own error form (a non-empty `message` and a numeric `code` equal to the status,
  under exactly these keys) keeps
  its status, so that a 404 means not found, and its message, unless the message repeats a
  configured secret (the token, a header value, a password in `management_url`; values from 8
  characters), answers a rejected credential (401, 407) or is longer than 1000 characters. Any other
  answer, such as a gateway's page, is an error that names the status and never counts as not found.
  A certificate the provider does not trust is now named as such when the startup check fails
  (#157).
- Provider: a refresh removes a group, network, network router, network resource, peer, policy,
  posture check, route, setup key, token, DNS zone, DNS record, nameserver group or identity
  provider from state only on NetBird's 404, no longer on any error whose text says "not found",
  such as a 500 or a gateway's page (#157). A token NetBird no longer knows answers 404 too; the
  startup check stops the provider on it before anything is read.

## [0.2.0] - 2026-12-19

Based on upstream `4aa1f36` (v0.0.11 plus [#263](https://github.com/netbirdio/terraform-provider-netbird/pull/263)),
built against NetBird v0.85.0 (tested against NetBird v0.85.0 and v0.84.1) and tested with
Terraform 1.14 to 1.17 and OpenTofu 1.12 to 1.13.

### Added

- Provider: when it is configured, the provider asks the Management API for the token's account
  and stops if the token is invalid, expired or revoked. NetBird answers every request of a
  revoked token with 404, so a refresh or `terraform destroy` with such a token used to drop
  every object from state while the objects stayed on the server. A token the server accepts
  but denies reading the account passes. The check is skipped while `management_url`, `token`
  or `tenant_account` is unknown during planning (#111).
- Provider: `account_id` (or `NB_ACCOUNT_ID`): the provider stops unless the Management API
  reports this account for the token, which catches a token of another account, server or
  environment. The request carries `tenant_account` like every other; a server that does not
  honour impersonation reports the token's own account (#111).
- `netbird_peer`: `created_at` and `ephemeral`, as the server reports them; also in the data
  source (#101).
- `netbird_account_settings` can be imported with the ID `current`: the account of the token,
  when the token sees exactly one account (#19).
- `netbird_account_settings`: `metrics_push_enabled`, `auto_update_always`,
  `peer_hostname_collision_rejected`, `agent_network_only` and `dashboard_features`, also in
  the data source (#23). `agent_network_only = true` together with
  `dashboard_features.agent_network = false` is rejected at plan time.
- `netbird_posture_check`: `certificate_check` block, requiring a peer certificate that chains to
  one of the given PEM CA certificates (iOS and Android always fail it). Entries are checked at
  plan time with the server's own parser, and a block needs at least one. Also in the data
  source (#26).
- `netbird_scim`: `connector_id`, the Dex connector for setups with the embedded identity
  provider; also in the data source (#27).
- `netbird_peer`: `ipv6`, the peer's IPv6 overlay address; left out, the server-assigned address
  is kept, set, the peer moves to it (canonical form only). Also in the `netbird_peer` data
  source (#24).
- `netbird_reverse_proxy_service`: `private` and `access_groups` for NetBird-only services
  (reachable over the tunnel by the given groups, with a server-generated access policy);
  the private-service rules (HTTP mode, at least one group, no blank group IDs, no bearer
  auth) are checked at plan time, also for a service that stays private from its state. An
  update stops before writing when `private` or `access_groups`, shown unchanged by the plan,
  changed on the server after the plan. Peers reach a private service only through a proxy with
  private access enabled (`NB_PROXY_PRIVATE=true`). Also in the data source (#25).
- `netbird_reverse_proxy_service`: `access_restrictions.crowdsec_mode` (CrowdSec IP reputation),
  `targets[].access_action` (`inherit`, `bypass` or `block` for a target's path; left out, the
  server keeps the current action) and `targets[].options.direct_upstream` (dial through the
  proxy host's network). Also in the data source (#45). The plan refuses what the server would
  reject: a `bypass` target on a private service; `bypass` or `block` outside HTTP mode or on a
  path that is not a canonical prefix; two enabled targets on one path once a target has `bypass`
  or `block`; and a loopback,
  multicast, link-local or malformed host with `direct_upstream` (the server's rules for the
  service's mode and target type). Options cleared on the server read as no options, not as an object
  of nulls that plans an update. `direct_upstream` on a TCP, UDP
  or TLS service, which NetBird stores but does not apply, gets a plan warning. What only an
  in-place update meets, because the server keeps a left-out action from the current target at
  that path (a kept `bypass` on a private service, a dropped `bypass` or `block` path while no
  target sets an action, a left-out action while two current targets share a path), is a plan
  warning, since the plan cannot tell an update from a replacement, and the update stops before
  writing.
- Data sources `netbird_groups` and `netbird_users`, listing the groups and users that match
  every configured filter (at least one is required), sorted by ID (#7; upstream
  [#225](https://github.com/netbirdio/terraform-provider-netbird/pull/225) by Benjamin Dupuis).
  `netbird_users` lets the server filter on `is_service_user` (unless an `auto_groups` ID is
  non-ASCII or holds `;`, `` ` `` or `K`, which other characters normalize to: then every user is
  listed to check the ID is not ambiguous), matches `name = ""`,
  `email = ""` and `issued = ""` against users without one, and refuses a `role` NetBird does not
  report at plan time; `netbird_groups` matches `name = ""` against a group without a
  name, which JWT group sync can create.
- `netbird_account_settings`: `user_email_mapping_enabled` (NetBird Cloud only), resolving user
  IDs to email addresses in streamed activity and network traffic events; left out, the
  account's value is kept. Also in the data source. A self-hosted server does not store it and
  reports `false`; a server older than v0.84 does not report it, and the attribute stays null
  (#109).
- `netbird_account_settings`: `pq_mlkem_mode` (`off`, `permissive` or `strict`), the minimum
  ML-KEM post-quantum mode for peers that support it (experimental in NetBird); left out, the
  account's mode is kept: an update that does not set it leaves it out of the request. Also in
  the data source. Requires NetBird 0.85 or newer: a 0.84 server ignores the mode and does not
  report it, so the attribute stays null there (a plan that changes another setting shows it
  as known after apply), and an apply that sets it stops before it writes anything. When the
  plan shows the mode unchanged and it changed on the server after the plan was made, an
  update stops before writing and asks for a new plan, instead of reverting the change or
  ending with another result than planned; a mode the plan changes is written as planned
  (#133; #74 extends this to the other account settings).

### Changed

- Built against the NetBird client library v0.85.0 (was v0.83.2); the acceptance suite runs
  against a NetBird v0.85.0 server (#108, #109, #133). NetBird v0.85 also updates a peer's
  stored location when the geolocation data gives another country or city for the address the
  peer already connects from, so `country_code` and `city_name` of `netbird_peer` can change
  while the peer's address stays the same.
- The NetBird minor line before the tested one is supported as well: the acceptance suite also
  runs against its newest release (v0.84.1 today), with the provider unchanged. The supported
  NetBird lines are 0.85 and 0.84; 0.83 and 0.82, which 0.1.x supports, are no longer tested
  (#32, #133).
- `netbird_account_settings` sends only the settings the configuration sets; the others keep
  the server's current values even if they changed between plan and apply (previously the
  planned prior state was sent back).
- `netbird_peer` updates start from the live peer and change only the attributes the
  configuration sets. When a setting the plan shows unchanged changed after the plan, an
  in-place update stops before writing anything and asks for a new plan (#74 extends this to
  the other resources). An
  address the server refuses (outside the account range, peer not in an IPv6-enabled group,
  already in use) changes nothing else, and changing login or inactivity expiration on a peer
  added with a setup key is refused before anything is sent.
- `netbird_policy`: the `authorized_groups` docs name two known limitations. Under
  `ignore_changes` on `sources`, a forced replacement is planned first as an update with the
  stored sources, so a non-empty map that omits a stored source is rejected during
  planning; and an imported rule without restrictions reads the map as null, so `{}` plans
  one update that sends the same permissions (#120).

### Fixed

- `netbird_reverse_proxy_service`: `targets = []` and a target with `target_id = ""` are refused
  when the configuration is validated. The server refuses both in every mode, so such a
  configuration used to plan and fail at apply (an empty list on a service whose configuration
  sets a TCP, UDP or TLS mode was already refused at the create plan), and a replacement that
  destroys before it creates deleted the current service before the create failed. A list or
  an ID known only at apply still plans. Terraform validates these values before it applies
  `ignore_changes`, including during destroy and refresh-only plans: a configuration that kept
  such a placeholder for an existing service under `ignore_changes` must give a valid target
  instead, and a literal `targets = []` is refused in a resource with `count = 0` too (#131).
- `netbird_reverse_proxy_service`: `-replace` and `replace_triggered_by` no longer stop on
  "Host not usable" when `ignore_changes` keeps a target's `target_type`, `host` or
  `options.direct_upstream` that the new target's host does not fit, for example a stored
  `subnet` type next to the left-out host of the new `peer` target. Terraform plans against the
  current service first, with the kept values in the configuration, and only then plans the new
  service as written. On that first plan a host problem is now a warning when it depends on a
  value that the current target at the same index has, and the new service's create plan
  refuses what still applies. An in-place update with such a problem gets the same warning
  instead of the plan error, and its apply stops before sending the update; a host known only at
  apply is checked there too. A host that fails whatever stands in place of those values, a
  target the current service does not have, and every host problem of a new service stay plan
  errors (#132).
- `netbird_policy`: a new rule that sets neither `sources` nor `source_resource`, or neither
  `destinations` nor `destination_resource`, fails at plan. The server refuses a rule without a
  source or a destination, so such a configuration used to plan and fail at apply. A selector
  known only at apply, or set to an empty list, still plans (#119).
- `netbird_policy`: an existing rule whose configuration leaves out both selectors of a side
  (`sources` and `source_resource`, or `destinations` and `destination_resource`) keeps the
  selector it has. Such an update used to plan the side as unknown, send no selector for it and
  fail at apply, as soon as anything else in the policy changed. Every update now reads the policy
  before writing and stops when a rule's selectors or `authorized_groups` on the server are no
  longer the ones the plan was made from, instead of overwriting that change; this also covers
  values kept through `ignore_changes`. A selector whose counterpart is set in the configuration
  now plans as null instead of unknown (#134).
- Provider: while `management_url`, `token` or `tenant_account` is unknown during planning (for
  example when the same configuration creates the server), the provider sends no request. It
  used to plan against `NB_MANAGEMENT_URL`, `NB_PAT`, `NB_ACCOUNT` or `https://api.netbird.io`
  instead, so a data source read sent the token to that server and planned with its answer. A
  data source read, refresh or import that needs the API now fails with an error that names the
  unknown value; a Terraform that supports deferred actions defers them instead. An unknown
  `token` is no longer reported as missing (#90).
- `netbird_policy`: an update of a `netbird-ssh` rule whose configuration leaves `authorized_groups`
  out (for example after an import) or covers it with `ignore_changes` keeps the rule's SSH
  restrictions. The update replaces the rule, and the request carried no map, so the server stored
  none and every active NetBird user could log in as any local user. The plan now keeps the stored
  map, and the update reads the rule from the server before writing: a planned map is sent only
  while the server still has the stored map the plan was made from, and the update stops when that
  map changed since; where the plan could not keep a map (nothing stored, the protocol or a source
  known only at apply), the update sends the map the server has, and stops when it has no entry for
  a new source. The update also stops when the stored rule is gone. A replacement creates the new
  rule without a map as before, and `authorized_groups = {}` still lifts the restrictions (#118).
- `netbird_reverse_proxy_service`: a TCP, UDP or TLS service whose configuration leaves `mode` out
  (for example after an import) can be updated in place again; the stored mode is kept in the plan
  and sent, where a request without one was validated as a change to HTTP and refused; a TLS
  service left without `listen_port` sends its current port, which the server requires on every
  TLS request. A mode change is a plan warning and the update stops before writing, since the
  server does not change the mode of a service. A disabled target on an existing L4 service is
  a plan warning, so `-replace` can plan, and the update refuses it. A `listen_port` and mode
  known at plan time are checked against each other when a service is created: a TLS service needs a
  nonzero one and an HTTP service none, so a replacement with such a port does not delete the
  current service before the create fails; on an existing service it is a warning, and the
  update is refused before writing. `-replace` and `replace_triggered_by` plan against the
  current service before the new one, whose mode may differ: on that first pass, with `mode`
  left out or with the stored L4 mode that Terraform puts in for `ignore_changes = [mode]`,
  checks that only the current L4 mode fails (such as an `access_action` on a target, or
  `private = true`) are warnings too, and the new service's create plan checks its own mode
  (#121). A configuration that sets an L4 mode together with `private = true` is still refused. The other settings the server refuses for a mode are checked the same way, so a
  replacement that changes the mode does not delete the current service either. On a TCP, UDP
  or TLS service these are `enabled = true` in `password_auth`, `pin_auth`, `bearer_auth` or a
  `header_auths` entry (`link_auth` is accepted), a `targets` list without exactly one target,
  a target with `port = 0`, a target `path` other than `""` or `"/"`, and target options
  `skip_tls_verify = true`, `path_rewrite` set, or `custom_headers` with at least one entry;
  on an HTTP or UDP service, `proxy_protocol = true` (#121). `listen_port = 0` (auto-assignment) stays 0 in the
  state, where the assigned port made every apply fail as inconsistent; an import and the data
  source show the assigned port, and an update that does not configure the assigned port itself
  (left out after an import, or 0 or another port under `ignore_changes`) keeps the server's
  assignment. A stored `""` mode that `ignore_changes` keeps no longer
  fails an update (#77). An enabled target of an enabled HTTP service with protocol `tcp` or `udp`,
  which the server stores but the proxy refuses, is refused at a create plan when both are known
  then, so a replacement of an L4 service by an HTTP one does not delete it first; an update of an
  enabled HTTP service refuses it before writing. On NetBird v0.84.1 and v0.83.2 an update through the API makes a service
  created by `netbird expose` permanent, also with this fix (#123), and an update of a disabled
  service, such as a rename or a domain change, can serve it on the proxy again (#126), and the
  proxy keeps listening on a TCP service's old port after a `listen_port` change (#127).
- `netbird_scim`: `prefix` is read from the server, so a change outside Terraform shows and an
  import has it (the data source has it too). A change of `prefix` is made in place instead of
  replacing the integration, so it keeps its ID and the token the identity provider uses.
  A configured `enabled` the new integration does not have is applied (the create request has no
  `enabled`, so an update follows the create; it does not turn the integration on when the
  create's answer already differs from the plan otherwise); when the new integration has another
  provider, prefix, `enabled`, filters or connector than planned, the apply fails naming them
  and keeps the integration and its token in the state, marked tainted, as the next apply would
  otherwise replace it with a new token: run `terraform untaint` (`tofu untaint`) to keep it and check the next
  plan, since another provider still replaces it until the configuration matches (create-time
  provisioners did not run for it). A refresh now tells a deleted integration by the 404 status,
  whatever the message says, and keeps the integration on another error whose message contains
  "not found". A prefix change no longer plans the token as unknown. An update sends only the attributes the plan
  changes, so one that `ignore_changes` keeps is not written back over a change made in NetBird
  since, and an answer that differs from the plan fails the apply with the answer in the state;
  a left-out `connector_id` takes the answer. A left-out `prefix` or `connector_id` is therefore
  known only after apply on an update, which a resource depending on it (for example through
  `replace_triggered_by`) may plan as a change; configure the value when Terraform owns it. A null element in `group_prefixes` or
  `user_group_prefixes` is refused at plan time instead of dropping the whole list
  (#63; found by the upstream audit
  [#256](https://github.com/netbirdio/terraform-provider-netbird/issues/256)).
- `netbird_reverse_proxy_service`: auth secrets the API does not return (`password_auth.password`,
  `pin_auth.pin`) are read as null instead of `""`, so an imported service matches a configuration
  that leaves them out; also in the data source. A service whose state still holds the `""` an
  earlier version read, and whose configuration leaves the secret out, plans one update; it keeps
  a secret on the server only for a method enabled on the server and in the configuration, and
  clears the secret of a disabled one. After an import, an explicit `""` no longer matches and
  plans an update; leave the secret out, and set it again if the service has to be created anew
  (#60; upstream
  [#213](https://github.com/netbirdio/terraform-provider-netbird/pull/213)).
- `netbird_identity_provider`: the types `authentik`, `keycloak` and `adfs`, which the server
  accepts, are no longer refused at plan time; the accepted list is checked against the server
  source at the pinned version (#54; upstream
  [#163](https://github.com/netbirdio/terraform-provider-netbird/issues/163),
  [#255](https://github.com/netbirdio/terraform-provider-netbird/issues/255)).
- `netbird_policy`: `authorized_groups` is checked as the server does, at plan time: a non-empty
  map needs an entry for every group in `sources` and may have other keys. It was refused for an
  extra key and accepted without an entry for a source, which the API then refused. An empty map
  is kept (the server leaves it out of the response). A null entry such as `g1 = null` is refused,
  since the server stores it as `[]`, which allows every local user: write `[]` for that. An empty
  key is refused as well, as it names no group. A null element in `sources` or `destinations` is
  refused too: it used to send the whole list as null, which the server refused (#97).
- Docs: `netbird_dns_settings` and `netbird_account_settings` say that a destroy leaves the
  settings on the server; `netbird_peer` describes adopting a peer, a new `id` (and its limits),
  what a destroy deletes and what makes NetBird refuse it, and how to stop managing one, or one
  instance of several, without deleting it (#99).
- `netbird_dns_record`: `ttl` takes 0 to 2147483647, the largest TTL resolvers honour and a
  32-bit NetBird server or peer can take; it was limited to 60 to 86400, while the server's own
  check refuses only a negative TTL (#96).
- Docs: the import examples of `netbird_dns_record` (`zone_id:record_id`) and `netbird_dns_zone`
  imported the wrong resource; the resources that support import without an example
  (`netbird_peer`, `netbird_identity_provider`, `netbird_scim`, `netbird_reverse_proxy_domain`,
  `netbird_reverse_proxy_service` and the agent network guardrail, policy and provider) have one
  now (#98).
- `netbird_user`: a change the API cannot make is no longer planned as an update that is silently
  lost or as a replacement that deletes the user and its tokens. NetBird does not change a user's
  name, email or kind (`is_service_user`), so a change of any of them is refused at plan time, or,
  for a value known only at apply, by the update before it writes (#56). This holds for in-place updates: applying a replacement plan, such
  as one from `-replace`, deletes the old user and all its personal access tokens. For a service user under
  another name or a user of the other kind, declare a new `netbird_user` (removing a regular
  user deletes the peers it registered); a regular user's name
  comes from the identity provider, so change it there and leave `name` out or match it. `is_service_user` is optional: left
  out, a new user is a regular user and an existing one, such as an imported identity provider
  user, keeps what it is (#64; upstream [#140](https://github.com/netbirdio/terraform-provider-netbird/issues/140)).
  A new user that cannot be created as configured is refused at plan time, or, for a value known
  only at apply, by the create before it sends anything: `is_blocked = true` (the create request
  has no block flag), the `owner` role, a service user with an email, or a regular user without a
  name and email. `role` and `auto_groups` no longer default to `user` and `[]` for an existing
  user: left out, an imported or existing user keeps its role and groups, where an apply used to
  demote it and clear them; a new user still gets `user` and no groups. An update reads the user
  just before writing, and stops when an attribute the plan shows unchanged changed by then (a
  change between that read and the write is not seen); what the configuration leaves out is sent as the server has it then.
  With `ignore_changes` on part of `auto_groups`, a planned list equal to the configured one
  cannot be told from a configured change: a group the server changed after the plan is then
  written back.
  With an external identity provider, when the provider returns profiles but not this user's (as
  for service users), NetBird does not report its block flag and lists it as unblocked and active
  (#112): the flag (and `status`) then reads as null, in the resource and the
  `netbird_user` data source, except for the user the provider
  authenticates as, which NetBird would refuse if blocked; since the update request always carries the flag,
  an update of such a user is refused instead of unblocking it unseen, unless `is_blocked` is
  planned (configured and not kept by `ignore_changes`): the planned flag is sent and kept as sent, and planned again on the next read,
  which leaves it out again. When the answer to an
  update leaves an unconfigured flag out and a new read cannot establish it either, the apply reports the
  update as not verified. The issue method is known only after an update, since its
  answer can report it again or leave it out; a regular user's name and email, left out, are known only after
  any update, since they come from the identity provider. For the caller not fully reported, a
  planned regular user's name or email (configured, or kept by `ignore_changes`) is refused, since
  NetBird's fallback cannot confirm it; for another regular user it must match what NetBird lists. While the profile is not reported, the plan compares a
  configured email with the locally stored one NetBird lists instead, when that is not empty
  (#112). When the answer to an update reports another name, email, role, groups or block flag
  than planned (changed meanwhile by another writer or the identity provider), the state takes
  the answer and the apply reports it. An update of a user holding a role NetBird refuses in a
  write, such as `unknown` from an invitation, is refused unless a supported `role` is configured and planned (not kept by `ignore_changes`). Blocking an
  unblocked account owner is refused at plan time. With an unreported flag, a configured `is_blocked` is sent only when the
  plan holds it, not one `ignore_changes` kept from an older read that differs from it (an equal one cannot be told apart and is
  sent). `role` accepts `agent_network_admin` and `usage_viewer`, which NetBird
  knows too, and `last_login`, `issued` and `is_current` are known only after an update, since they
  can change between plan and apply.
- `netbird_user` (resource and data source): `last_login` keeps the fractional seconds NetBird
  reports instead of cutting them off. The resource plans it as known after apply on an update,
  so a login between plan and apply no longer fails the apply with an inconsistent result.
- `netbird_network_resource`: `groups` is optional. A resource can exist without groups, for
  access through policies that name it as `destination_resource`, and with `groups` left out an
  update keeps the groups the resource has when it reads them just before writing, including ones
  a `netbird_group` adds, instead of removing them; `[]` removes all. Every update reads the resource
  first and stops when an attribute the plan keeps as it was (as under `ignore_changes`) changed in
  NetBird since, so a resource disabled there is not enabled again. Removing the resource
  from a group that lists it more than once removes one entry per apply, which reports the group
  still listing it (#113); an update that keeps that group keeps every entry without a notice;
  and a destroy is refused while the read just before the delete shows a group listing it
  twice, or fails for another reason than the resource being gone. Both see the groups at one moment, so a change in NetBird between that read and
  the write is not caught. A null element in `groups` is refused at plan time (#55; upstream
  [#166](https://github.com/netbirdio/terraform-provider-netbird/issues/166),
  [#156](https://github.com/netbirdio/terraform-provider-netbird/issues/156),
  [#230](https://github.com/netbirdio/terraform-provider-netbird/issues/230)).
- A destroy no longer fails when the object disappeared between the refresh and the delete: a
  delete the Management API answers with a 404 error counts as done in every resource, and so does
  a group delete answered with 400 when the group's lookup answers 404, since NetBird answers 400
  for a group that is gone (#100; upstream [#196](https://github.com/netbirdio/terraform-provider-netbird/pull/196)).
  A 404 from a proxy in front of NetBird fails when its body is empty, text or HTML, but a proxy
  that answers 404 with a JSON body (for example `{"error":"route not found"}`) is read as
  NetBird's and the object leaves the state while it stays. Other known limits, all rare: a
  revoked token makes NetBird answer 404 for every request, so a destroy with it drops the objects
  from the state while they stay, and so does a refresh of the resources whose read counts a 404 as
  gone (a check of the token when the provider starts is planned in #111); a peer whose delete
  races a concurrent policy delete can get the policy's 404 and stay, and so can a regular user
  whose peer is deleted while the user's delete runs. `netbird_network_resource` is stricter: it
  counts only NetBird's not-found answer for that resource, so a revoked token, or a resource
  moved to another network after the plan with the old network deleted, fails the destroy and
  keeps the state.
- `netbird_reverse_proxy_service`: a refresh keeps the stored target order when the server
  returns exactly the stored targets in another order; the server loads them without an order, so
  an unchanged service could plan a reordering (#50). A target changed outside Terraform keeps its
  stored position too when each endpoint (target ID, type, port, protocol and path as written, a
  left-out path apart from `"/"`) is held by one target before and after, so the plan shows the
  change without a reordering, and each configured host stays on its own target (#115). When a
  target was added or removed, an endpoint is shared, or the stored order would change which
  target serves a path (the last enabled one listed for it, with `""` and `"/"` counted as one
  path as well as two), the server's order stands with the change. The order is decided apart
  from the values: a refresh keeps a configured host, path spelling or option only on a target
  whose endpoint occurs once in state and once on the server, so targets that share an endpoint
  keep the server's values. A create or update pairs the server's answer with the configuration
  by position, since NetBird answers in request order. If a position holds another endpoint,
  the apply fails and state takes the server's targets, so a created service stays tracked
  (tainted).
- `netbird_policy`: a rule with `sources = []` or `destinations = []` (for example from an empty
  variable) no longer fails the apply with an inconsistent result. The server reports no groups as
  null; a side without groups or a resource reads as `[]`, also on import and in the
  `netbird_policy` data source, since NetBird needs one of the two on each side (#59; upstream
  [#103](https://github.com/netbirdio/terraform-provider-netbird/issues/103)).
- Docs: the examples of the `netbird_dns_settings`, `netbird_network` and `netbird_network_router`
  data sources declared resources instead of data sources; a unit test now checks every data
  source example (#65; upstream
  [#113](https://github.com/netbirdio/terraform-provider-netbird/issues/113),
  [#114](https://github.com/netbirdio/terraform-provider-netbird/pull/114)).
- `netbird_posture_check` and `netbird_policy`: an empty description no longer fails the apply.
  The server reports `""` for a description that is not set, so a posture check created without
  one, and a policy or rule with `description = ""`, read back differently from the plan. An empty
  value from the server now keeps the planned or stored spelling (`""` or none) (#58, #59; upstream
  [#153](https://github.com/netbirdio/terraform-provider-netbird/pull/153),
  [#154](https://github.com/netbirdio/terraform-provider-netbird/pull/154)).
- `netbird_dns_zone`: changing `domain` replaces the zone instead of planning an update the
  server refuses. The server deletes the old zone's records; a `netbird_dns_record` whose
  `zone_id` refers to the zone is created again in the new zone when the same apply replaces it
  (check the plan: `-target` or `ignore_changes` can leave it out) and its name lies within the new
  domain, spelled with the same case; other records are lost. For values known at plan time, these create rules are
  checked before the old zone is deleted: the domain format (no wildcard or trailing dot), a name
  of at most 255 bytes, and at least one distribution group. Whether the new domain is free and
  the groups exist is checked only by the server; `lifecycle { create_before_destroy = true }`
  creates the new zone first, so a refused create leaves the old one in place (#57; upstream
  [#188](https://github.com/netbirdio/terraform-provider-netbird/issues/188)). The replacement is
  also planned while the domain is unknown at plan time, even if it resolves to the same domain;
  the `domain` description says what that deletes (#114).
- `netbird_nameserver_group`: `domains` accepts single-label match domains such as `lan` or
  `consul`, and mixed-case names such as EKS endpoints; the plan checks them the way the server
  does (no wildcards, an optional trailing dot, labels of at most 63 characters), and a null element
  is refused (#53; upstream
  [#145](https://github.com/netbirdio/terraform-provider-netbird/issues/145),
  [#146](https://github.com/netbirdio/terraform-provider-netbird/issues/146)).
- `netbird_reverse_proxy_service`: an `access_restrictions` block that sets nothing (for example
  `crowdsec_mode = null`), or an empty list in it such as `allowed_cidrs = []`, no longer fails
  the apply with an inconsistent result. A subnet target without a host, or with a host the
  server refuses, is refused at plan time.
- `netbird_reverse_proxy_service`: a target that leaves `path` out plans `path = null` (the
  server's `/`) on a create or an update instead of "known after apply", so a target kept at
  another path, for example after an import, shows that it moves to `/`.

## [0.1.0] - 2026-11-23

First release of the fork. Based on upstream `4aa1f36` (v0.0.11 plus [#263](https://github.com/netbirdio/terraform-provider-netbird/pull/263)),
built against NetBird v0.83.2 and tested with Terraform 1.14 to 1.17 and OpenTofu 1.12
to 1.13.

### Added

- `netbird_account_settings`: `local_mfa_enabled` (upstream [#227](https://github.com/netbirdio/terraform-provider-netbird/pull/227) by Nathan).
- `netbird_account_settings`: `network_range_v6` and `ipv6_enabled_groups`, also in the data source
  (#3; upstream [#272](https://github.com/netbirdio/terraform-provider-netbird/issues/272)).

### Changed

- `netbird_account_settings`: `network_range` and `network_range_v6` must be written in canonical
  CIDR form (host bits zero, lower case, shortest IPv6 form), the way the server returns them;
  any other spelling used to fail the apply with an inconsistent result.
- The provider address is `registry.terraform.io/arzner/netbird` (#6). Releases are signed
  with the key in `release-signing-key.asc` and their notes come from this file.
- The acceptance suite runs with OpenTofu as well as Terraform: Terraform 1.14 to 1.17 and
  OpenTofu 1.12 to 1.13 on `main`, the newest line of each on pull requests (#16). Terraform
  1.12 and 1.13 are no longer tested.
- Compatibility policy with NetBird releases in the README, and a daily acceptance run against
  the newest NetBird release that opens an issue when it fails (#17).
- Built against the NetBird client library v0.83.2 (was v0.81.0-canary.pr-7662.1); the acceptance
  suite runs against a NetBird v0.83.2 server (#3; upstream [#280](https://github.com/netbirdio/terraform-provider-netbird/pull/280) bumps to 0.83.1).

### Removed

- The upstream-only workflows `agent-acceptance-review.yml` and `pr-metadata.yml`
  and the CodeRabbit configuration: they depend on NetBird's agent network and
  review integrations, which this repository does not have.

### Fixed

- `netbird_account_settings` no longer resets the settings it does not manage, such as local MFA,
  IPv6 groups or metrics push (#2; upstream [#243](https://github.com/netbirdio/terraform-provider-netbird/issues/243), [#278](https://github.com/netbirdio/terraform-provider-netbird/issues/278)). The update starts from the account's
  current settings (upstream [#244](https://github.com/netbirdio/terraform-provider-netbird/pull/244) by chad-loder) and, beyond that, sends back as they are the
  settings the compiled client library does not know, so a management server newer than the
  library keeps them too.
- `netbird_account_settings` updates and refreshes the account by its ID and no longer panics on
  an empty or failed account list (#4; upstream [#118](https://github.com/netbirdio/terraform-provider-netbird/issues/118), [#277](https://github.com/netbirdio/terraform-provider-netbird/issues/277), fix [#276](https://github.com/netbirdio/terraform-provider-netbird/pull/276) by Tim Rabl): a failed list
  is an error everywhere; an empty list is an error on create, update and in the data source,
  while refresh removes a resource whose account is no longer listed.
  Importing `netbird_account_settings` therefore needs the real account ID; any other ID now
  fails as a missing object instead of binding to the token's account.
- Management API responses are bounded to 64 MiB, error responses included, and their
  connections are released.
- `netbird_group` with attached network resources can be updated again; a plan without
  `resources` keeps the attached ones instead of detaching them (#5; upstream [#104](https://github.com/netbirdio/terraform-provider-netbird/issues/104), [#150](https://github.com/netbirdio/terraform-provider-netbird/issues/150),
  fix [#268](https://github.com/netbirdio/terraform-provider-netbird/pull/268) by Andreas Wapf).

[Unreleased]: https://github.com/arzner/terraform-provider-netbird/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/arzner/terraform-provider-netbird/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/arzner/terraform-provider-netbird/releases/tag/v0.1.0
