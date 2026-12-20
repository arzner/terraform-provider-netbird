#!/bin/bash
# Move this checkout's NetBird module to the release given as $NB_VERSION, so
# the images, the harness and the provider are all built from it. Only a
# release at or after the one go.mod pins is accepted: the provider follows
# the pinned library's API and does not build against an older one. An older
# server is the previous-minor acceptance job's case, which keeps the pinned
# library and only swaps the server images.
set -euo pipefail

module=github.com/netbirdio/netbird
release='^v[0-9]+\.[0-9]+\.[0-9]+$'
if ! [[ $NB_VERSION =~ $release ]]; then
  echo "::error::netbird_version must look like v1.2.3, got: $NB_VERSION"
  exit 1
fi
pinned=$(go list -m -f '{{.Version}}' "$module")
if ! [[ $pinned =~ $release ]]; then
  echo "::error::go.mod pins $module at $pinned, not a release, so netbird_version cannot be compared with it"
  exit 1
fi
if [[ $(printf '%s\n%s\n' "$pinned" "$NB_VERSION" | sort -V | head -1) != "$pinned" ]]; then
  echo "::error::netbird_version $NB_VERSION is older than the pinned $pinned, and the provider does not build against an older library. The previous-minor acceptance job, which runs on every push and pull request, tests an older server with the pinned library."
  exit 1
fi
echo "pinned $pinned, testing against $NB_VERSION"
go get "$module@$NB_VERSION"
go mod tidy
