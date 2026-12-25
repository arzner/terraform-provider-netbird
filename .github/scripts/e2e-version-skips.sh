#!/bin/bash
# List the acceptance tests a run skipped because the NetBird server under test
# is older than the feature they cover (testRequireNetBird), with the release
# each one requires, as Markdown for the job summary. Skips for other reasons
# are not listed. The argument is the output of `go test -v`.
set -euo pipefail

log=$1
# The reason as netBirdSkip words it (netbird_version_test.go);
# Test_netBirdSkip checks that the two agree.
reason='Test[^ ]* requires NetBird [0-9.]+ or newer; the server under test is v[^ ]+'

echo "### Tests skipped: the feature needs a newer NetBird"
echo
if ! [[ -s $log ]]; then
  echo "The suite did not run, so nothing is known about its skips."
  exit 0
fi
skips=$({ grep -oE "$reason" "$log" || true; } | sort -u)
if [[ -z $skips ]]; then
  echo "None."
  exit 0
fi
echo "| Test | Requires NetBird | Server under test |"
echo "| --- | --- | --- |"
sed -E 's/^([^ ]+) requires NetBird ([^ ]+) or newer; the server under test is ([^ ]+)$/| `\1` | \2 | \3 |/' <<<"$skips"
