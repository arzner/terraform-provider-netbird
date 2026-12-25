# NetBird Terraform Provider

A Terraform and OpenTofu provider for [NetBird](https://netbird.io), released as
`arzner/netbird` (from v0.1.0). The goal is the most dependable way to manage
NetBird as code.

## Principles

- **An apply changes only what you declare.** Settings, members and attachments
  that are not in your configuration are left as they are, including ones this
  provider does not know yet. No silent resets.
- **Current with NetBird.** The provider is built and tested against the latest
  NetBird server releases, and new server features are tracked as issues.
- **Tested against real servers.** Every change runs the full acceptance suite
  against a NetBird deployment built from the pinned server version.
- **Plans you can trust.** No perpetual diffs, no inconsistent results after
  apply, clear errors instead of crashes.
- **Releases you can verify.** Semantic versions, a changelog for every release,
  GPG-signed checksums, signed commits.
- **Open to upstream.** This project started as a fork of
  [netbirdio/terraform-provider-netbird](https://github.com/netbirdio/terraform-provider-netbird);
  upstream changes are brought in regularly and fixes that apply there are offered
  back. [CHANGELOG.md](CHANGELOG.md) names the upstream commit each release is
  based on.

## Maintenance

How to contribute, the review and release process, roles and labels are in
[CONTRIBUTING.md](CONTRIBUTING.md).

- Upstream changes are ported through pull requests, commit by commit with
  signed cherry-picks; upstream history is not merged into `main`
  ([#124](https://github.com/arzner/terraform-provider-netbird/issues/124)),
  and history on `main` is never rewritten.
- A ported upstream pull request credits its author and links the original.
- Issues and pull requests here track what the fork changes; upstream issues are
  linked from them.
- Releases are tagged `vX.Y.Z` on `main` by the owner after the changelog section
  `## [X.Y.Z] - date` is merged; the release workflow builds and signs them with
  GoReleaser and uses that section as the release notes. A tag without notes fails.

## About

A Terraform Provider for managing your [NetBird](https://netbird.io) Account and its resources.

## Requirements

- [Terraform](https://developer.hashicorp.com/terraform/downloads) 1.14 to 1.17 or
  [OpenTofu](https://opentofu.org/) 1.12 to 1.13: the versions the acceptance suite runs
  with (pull requests use the newest line of each, `main` all of them). Older versions
  may work but are not tested.
- [Go](https://golang.org/doc/install) >= 1.26
- [NetBird Account](https://docs.netbird.io/)

## Building The Provider

1. Clone the repository
1. Enter the repository directory
1. Build the provider using the Go `install` command:

```shell
go install
```

## Adding Dependencies

This provider uses [Go modules](https://github.com/golang/go/wiki/Modules).
Please see the Go documentation for the most up to date information about using Go modules.

To add a new dependency `github.com/author/dependency` to your Terraform provider:

```shell
go get github.com/author/dependency
go mod tidy
```

Then commit the changes to `go.mod` and `go.sum`.

## Using the provider

```hcl
terraform {
  required_providers {
    netbird = {
      source  = "arzner/netbird"
      version = "~> 0.3"
    }
  }
}
```

Moving from `netbirdio/netbird` needs no change to resources or state beyond
the address: `terraform state replace-provider netbirdio/netbird arzner/netbird`.
Check usage in [docs](./docs/index.md).
To look up several objects at once, use the [`netbird_groups`](./docs/data-sources/groups.md),
[`netbird_peers`](./docs/data-sources/peers.md),
[`netbird_users`](./docs/data-sources/users.md), [`netbird_policies`](./docs/data-sources/policies.md),
[`netbird_networks`](./docs/data-sources/networks.md),
[`netbird_network_resources`](./docs/data-sources/network_resources.md),
[`netbird_routes`](./docs/data-sources/routes.md),
[`netbird_setup_keys`](./docs/data-sources/setup_keys.md),
[`netbird_posture_checks`](./docs/data-sources/posture_checks.md),
[`netbird_nameserver_groups`](./docs/data-sources/nameserver_groups.md) and
[`netbird_dns_zones`](./docs/data-sources/dns_zones.md) data sources.

To bring existing objects under Terraform in bulk, Terraform 1.14 and later have list
resources for [`netbird_group`](./docs/list-resources/group.md),
[`netbird_peer`](./docs/list-resources/peer.md), [`netbird_policy`](./docs/list-resources/policy.md),
[`netbird_setup_key`](./docs/list-resources/setup_key.md) and
[`netbird_user`](./docs/list-resources/user.md): `list` blocks in a `.tfquery.hcl` file find
the objects with `terraform query`, and `terraform query -generate-config-out=generated.tf`
writes a resource block and an import block by identity for each, as an import of the object
reads it. A list block returns the first 100 objects by ID unless its `limit` says otherwise.
Review the generated file and the plan before applying, and do not apply a plan that replaces
an imported object.

A plain `terraform query` lists the identity of every matching object. The provider checks an
object only when Terraform asks for its resource body, with `include_resource = true` or
`-generate-config-out`. Where it cannot tell that the generated configuration of an object is
safe to apply, it leaves the object out of the results, with a warning whose summary names the
object (type, name and ID) and the attribute. So generation can list fewer objects than a plain
query. The limit counts the objects listed, so it can also reach further down the list. The
provider does not repair an object for you.

The resource can read some of the objects left out, but the provider cannot vouch for the
configuration Terraform would generate for them. Import such an object by hand, with a resource
block you write and an import block. That is an object

- with a string that forces replacement and is valid JSON, which Terraform may write as
  `jsonencode(...)` of another string (a setup key named `null ` would be replaced by one named
  `null`); the warning gives the literal to write;
- with an attribute Terraform would write so that it does not read back, such as a map key or
  JSON object key `for`; write such a map key quoted (`"for" = [...]`).

An object that the resource's own validation refuses is left out, as NetBird can hold values the
resource does not accept (a role it does not know, a port written `00080` or `+80`, an empty
`authorized_groups` key): the generated configuration would fail validation. It can be imported
by hand, with the refused attribute left out of the resource block, but correct the value in
NetBird first: an import that succeeds does not make the object safe to manage, as an attribute
left out can change on a later update (a rule without `ports` loses its port restriction).

An object holding a string or map key outside Unicode normal form C (a decomposed accent, a Kelvin
sign for K) is left out too, with one warning for each such field. Terraform holds every string in
NFC, so the provider cannot guarantee that the generated configuration keeps the exact spelling.
Where the field is an ID, or two map keys differ only in normalization, the read of an import
fails as well: correct the object in NetBird before you import it. Otherwise, to have the object
listed, correct the spelling in NetBird; a field that names a related object, such as a group's
or a peer's name, is corrected in that object. Or import the object by hand and review the plan
of each change: where the resource writes the field, Terraform can write it in another spelling.

Another string that is valid JSON, which `jsonencode(...)` would write as a different string, is
listed with a warning that gives the assignment to write in the generated block. If you leave the
expression as generated, the plan proposes a change, or fails where the resource does not let the
value change: a user's name cannot be changed. Two list blocks that find the same object import
it under two addresses, so write list blocks whose filters do not overlap. Each list block reads
NetBird on its own, so an object that changes during a query can still be found by two of them:
check the generated import blocks for a repeated ID before applying.

OpenTofu has no list resources (opentofu#3787): find the objects with the plural data sources
above, which need at least one filter each, and import them with `import` blocks. The list
resource of groups leaves out the group `All`, and the `netbird_groups` data source does not:
filter it out yourself (`for g in data.netbird_groups.api.groups : g if g.name != "All"`), as
NetBird refuses to change it.

### Where to get it

- **OpenTofu Registry:** `arzner/netbird` (listing in progress, #6).
- **Terraform Registry:** not listed yet (#6). Until it is, install the provider
  from the signed [GitHub release](https://github.com/arzner/terraform-provider-netbird/releases)
  through a filesystem mirror. Verify the release first (below), then put the
  archive for your platform, unchanged, into
  `<mirror>/registry.terraform.io/arzner/netbird/` (for example
  `terraform-provider-netbird_0.3.0_linux_amd64.zip`) and point the CLI at it in
  `~/.terraformrc`:

  ```hcl
  provider_installation {
    filesystem_mirror {
      path    = "/path/to/mirror"
      include = ["registry.terraform.io/arzner/netbird"]
    }
    direct {
      exclude = ["registry.terraform.io/arzner/netbird"]
    }
  }
  ```

  Record the hashes in the lock file from the mirror, since the registry does
  not know the provider yet:

  ```shell
  terraform providers lock -fs-mirror=/path/to/mirror registry.terraform.io/arzner/netbird
  ```

### Compatibility with NetBird

Provider versions follow their own semantic versioning. Each release is built
against one NetBird client library version and passes the acceptance suite
against a NetBird server built from that same version: its *tested* version.
The tested NetBird minor line is supported, and so is the one before it: every
pull request and main build also runs the acceptance suite against the newest
release of the previous minor line, with the provider unchanged. Older servers
may work but are not promised.

| Provider | Tested with NetBird | Supported NetBird |
| --- | --- | --- |
| Unreleased (`main`) | v0.86.0, v0.85.2 | 0.86, 0.85 |
| 0.3.x | v0.85.2, v0.84.1 | 0.85, 0.84 |
| 0.2.x | v0.85.0, v0.84.1 | 0.85, 0.84 |
| 0.1.x | v0.83.2, v0.82.1 | 0.83, 0.82 |

A new NetBird release is adopted by bumping the dependency, which runs the
acceptance suite against the new server and the API spec check, and is
followed by a provider release. A daily workflow also runs the suite
against the newest NetBird release before the bump and opens an issue
labelled `netbird-latest` when it fails. A NetBird change that breaks
existing configurations is released as a new minor version (0.x) or, from
1.0, a major version, and spelled out in the changelog.

### Changes made outside Terraform

Manage an object either with Terraform or by hand, not both. An in-place
update reads the object before it writes, and when a value on the server is
neither the one the plan was made from nor the planned one, it stops with
"... changed after the plan" before it writes anything and asks for a new
plan, instead of discarding that change without having shown it or ending
with a result that contradicts the plan. That holds for values the plan
keeps and for ones it changes: a plan from A to B applies when the server
holds A or B, and stops when it holds C. Nested values are compared one by
one (a map key by key, list elements by their ID where it is unique, and the
lists of a posture check and a guardrail's models, which NetBird keeps in
the order given, by index, so each index may hold its prior or its planned
value), names
in any Unicode normalization form are the same name, and the error names
the changed attributes, never their values or map keys. The change can come
from another resource in the same apply: a new network range moves the
account's peers, so a peer whose address the same apply sets stops, and the
next plan and apply set it. This applies to the updates of
`netbird_account_settings`, the `netbird_agent_network_*` resources,
`netbird_dns_record`, `netbird_dns_settings`, `netbird_dns_zone`,
`netbird_exit_node` (whose `peers`, a set, are compared as a whole: NetBird
must hold all of them as before the plan, or all as planned), `netbird_group`,
`netbird_identity_provider`, `netbird_nameserver_group`,
`netbird_network`, `netbird_network_resource`, `netbird_network_router`,
`netbird_peer`, `netbird_policy`, `netbird_posture_check`, `netbird_route`,
`netbird_scim`, `netbird_setup_key` and `netbird_user`.

One exception: the ID lists NetBird keeps in the order it was given
(`auto_groups` of `netbird_setup_key` and `netbird_user`, `groups` and
`domains` of `netbird_nameserver_group`, `disabled_management_groups` of
`netbird_dns_settings`, `source_posture_checks` and a rule's `sources`,
`destinations`, `ports` and `port_ranges` of `netbird_policy`, `resources` of
`netbird_group`, the lists of `netbird_agent_network_policy`, `groups`,
`peer_groups`, `access_control_groups` and `domains` of `netbird_route`,
`peer_groups` of `netbird_network_router`, `ipv6_enabled_groups` and
`peer_expose_groups` of `netbird_account_settings`, and `target_groups` and
`target_users` of `netbird_agent_network_budget_rule`) are
compared with NetBird's order as the refresh before the plan read it,
position by position. A refresh reads these lists in NetBird's order, and
the provider records that order; the record counts only for a state that
holds the same order (an older provider version that writes the state leaves
the record behind, which then no longer counts). NetBird does not store an
update that changes only the order of a `netbird_policy` list, of a
`netbird_group`'s `resources` or of a `netbird_network_router`'s
`peer_groups`, and the apply warns ("Order not stored"): the state holds the
configured order until the next refresh, which reads NetBird's, so the next
plan shows the reorder again. Change the order together with another
attribute to store it, or configure NetBird's order to clear the difference. An update without a refresh asks
for one when NetBird's order differs from the state's. With NetBird's order read, `ignore_changes` on an
index keeps NetBird's element there, so a configuration that lists that
element at another index too plans it twice: for these lists (except the
policy's, which have their own rules) such an update is refused before the
write ("Value listed twice"), unless the state already holds the repeat.
A create, also that of a replacement, stores a value the configuration lists
twice as given, and the plan warns. A plan from A
to B stops there also when the server already holds B, writing nothing. The next plan shows no change, or, when the state
holds the same IDs in another order than NetBird, one update of the order.

The lists of `netbird_posture_check`, a guardrail's `model_allowlist.models`
and the `access_restrictions` lists of `netbird_reverse_proxy_service` are
read in exactly the order NetBird holds them, without the record of the ID lists: a reorder
outside Terraform is a change the next plan shows, and the apply writes the
configuration's order. With `ignore_changes` on an index, Terraform keeps the
position, not the element: a configuration `[A, C]` with index 0 ignored plans
`[C, C]` after NetBird reordered the list to `[C, A]`, and a configuration
changed to `[C, A]` plans nothing. A reverse proxy service's `targets` are read
in NetBird's order as well; values the state keeps beyond NetBird's answer,
such as a configured path spelling or a `host` left out of a cluster or subnet
target, stay with the target they belong to, not the one at the same index.
Where several targets share their `target_type` and `target_id`, a host left
out cannot be told apart, and an in-place update stops before it writes ("Host
needed"). A group's `peers` keep their index in the state; peers added
outside Terraform take, sorted, the indexes left. The data sources sort the
posture check lists, the models, the access restrictions and the peers.

`jwt_allow_groups` of `netbird_account_settings` are not such a list: they
hold group names, which NetBird matches by their bytes, and NetBird stores a
change of only their order. They have a rule of their own: a write never
rewrites a name NetBird holds, so a name NetBird holds in another spelling
keeps it, and switching between two spellings of one name has to be done in
NetBird. Names are matched by class of equivalent names, not by index, and a
write that cannot tell which of NetBird's names the plan keeps stops before
writing: rename or remove one of them in NetBird (see the attribute's
description).

The local user names of a `netbird_policy` rule's `authorized_groups` are
compared by their bytes, as NetBird matches them. Known limitation: the
provider confirms a state only when each key and name is NetBird's bytes or
their NFC by the provider's Unicode tables, so a provider and a CLI with
different tables (the release builds use Go 1.26, with Unicode 15; OpenTofu
may normalize with newer tables, and Terraform with older ones than a Go
1.27 build) cannot confirm a rule whose map NetBird holds with a key or
name the CLI normalizes into a third form. With an older provider than the
CLI, that is any character Unicode 16 or later composes or gave a combining
class; with a newer one, such a character in a string the CLI changes for
another reason too, such as a K written as U+212A KELVIN SIGN. An update of
that policy then stops with "Policy not recorded", also after a refresh,
and writes nothing; only an update with `-refresh=false` whose record a
build with the tables of the CLI wrote can still confirm the state, and it
then sends NetBird's bytes. Correct the spelling in NetBird, or use a
provider built with the Unicode tables of the CLI.

`netbird_reverse_proxy_service` is checked as a whole and more strictly. The
provider records the service as NetBird last returned it, on every refresh
and after each of its own writes. An update goes ahead only when the live
service is still exactly that record, or is already exactly what the update
sends. The comparison covers every field byte by byte, every list in
NetBird's order (the access restrictions' CIDRs and countries index by
index), the real listen port, and durations as NetBird spells them.
Anything else stops the update, including a change that matches the plan
only in part, such as a list that holds the planned value at one index and
the prior one at another, and the error names the changed fields by path,
never their values. Only the auth secrets, which NetBird does not return, and what the
server computes (`id`, `meta`, `proxy_cluster`, `terminated`, the address it
looks up for a `peer`, `host` or `domain` target) are left out. A state
without that record stops the update with "Reverse proxy service not
recorded": run plan again with refresh (without `-refresh=false`), which
records the service. Such a state was written by an older provider version,
or its record was cleared after a write. That happens when the service
changed while the provider was writing it, or when the read after a
successful POST or PUT failed. In each case the next update with
`-refresh=false` asks for a plan with refresh.

`netbird_token`, `netbird_reverse_proxy_domain`,
`netbird_reverse_proxy_token` and `netbird_user_invite` have nothing to
overwrite: they are replaced, not updated (an invite's `expires_in` only
regenerates it).

What an optional attribute the configuration leaves out does depends on the
attribute, and its documentation says which of three it is:

- **Kept as the server has it** (optional and computed): the plan shows the
  value from the last refresh as unchanged, so plans stay
  quiet, and an update does not revert it (it sends nothing for it, or the
  value it has just read). If that value changes on the server between the
  plan and the apply, the apply stops with "... changed after the plan"
  before it writes anything, rather than ending with "Provider produced
  inconsistent result after apply"; the next plan shows the new value. Many
  of these have a value a new object gets, such as `enabled = true` or a
  router's `metric = 9999`; an existing object keeps what it has.
- **Set to its default** (fields of policy rules, nameservers and reverse
  proxy targets, which are matched by position): the plan shows the default,
  and the apply writes it, also over a value set outside Terraform.
- **Cleared** (optional only): the plan shows it empty, and the apply sends
  it empty, so a value set outside Terraform is removed (a policy rule's
  `description`, say).

A few left-out attributes are the server's to decide and plan as known
after apply on an update (for example the settings of `netbird_scim`, a
network resource's `groups`, a policy rule's `ports`), and so do values the
server changes on its own, such as a setup key's `used_times` and
`last_used`; they are not compared.

This protects in-place updates only: a saved plan that destroys or adopts an
object acts on it as it is then. The NetBird API has no conditional updates
(no ETag or version), so a change made while an apply is writing, after the
update's read, is not detected, and an update the server refuses halfway (it
moves a peer's address before it checks a new name, for example) is recorded
as the server left it.

### Verifying a release

Each release carries `SHA256SUMS` and its detached signature `SHA256SUMS.sig`,
made with the release key in [`release-signing-key.asc`](release-signing-key.asc),
fingerprint `8226 2D3B EABB 9D3A C767 76E2 3233 D05C BBF2 3D26`. Terraform and
OpenTofu check the signature on install.

```shell
gpg --import release-signing-key.asc
gpg --verify terraform-provider-netbird_X.Y.Z_SHA256SUMS.sig terraform-provider-netbird_X.Y.Z_SHA256SUMS
sha256sum --ignore-missing -c terraform-provider-netbird_X.Y.Z_SHA256SUMS
```

## Developing the Provider

If you wish to work on the provider, you'll first need [Go](http://www.golang.org) installed on your machine (see [Requirements](#requirements) above).

To compile the provider, run `go install`. This will build the provider and put the provider binary in the `$GOPATH/bin` directory.

To generate or update documentation, run `make generate`.

There are two test suites, separated by the `e2e` build tag.

`make test` runs everything that needs nothing but Go — the conversion functions
each resource maps its API type through, the filter matching every data source
scores on, and the provider's own configuration. It takes about a second and needs
no Docker and no Terraform CLI, because the acceptance tests and the harness that
starts a deployment for them are not compiled into that build at all.

`make testacc` runs the acceptance suite as well, against a live NetBird
deployment that the harness brings up. It needs Docker, a Terraform CLI and
cgo (a C compiler; `CGO_ENABLED` not set to 0), because some tests read the
management store through the cgo SQLite driver.

```shell
make test      # fast: no deployment
make testacc   # everything, against a deployment
```

Both switches in `testacc` are load-bearing: `-tags e2e` compiles the harness and
the acceptance tests in, and `TF_ACC=1` is terraform-plugin-testing's own gate.
Dropping either one runs the fast suite and reports success without having tested
a deployment.

*Note:* Acceptance tests create real resources, and often cost money to run
against a hosted NetBird instance.
