#!/bin/bash
# List the acceptance tests a run skipped because the NetBird server under test
# is older than the feature they cover (testRequireNetBird), with the release
# each one requires, as Markdown for the job summary. Skips for other reasons
# are not listed. The argument is the output of `go test -v`.
set -euo pipefail

log=$1

echo "### Tests skipped: the feature needs a newer NetBird"
echo
if ! [[ -s $log ]]; then
  echo "The suite did not run, so nothing is known about its skips."
  exit 0
fi
# The reason is worded by netBirdSkip (netbird_version_test.go). It counts only
# for a test whose result is SKIP: another test can log the same words. A
# subtest's name can hold anything but spaces; one that would end a code span
# or a table cell is written with character references instead.
rows=$(tr -d '\000' <"$log" | LC_ALL=C awk '
  function cell(name) {
    if (name !~ /[`|\\]/) return "`" name "`"
    gsub(/&/, "\\&amp;", name)
    gsub(/</, "\\&lt;", name)
    gsub(/>/, "\\&gt;", name)
    gsub(/\|/, "\\&#124;", name)
    gsub(/`/, "\\&#96;", name)
    gsub(/\\/, "\\&#92;", name)
    gsub(/\*/, "\\&#42;", name)
    gsub(/_/, "\\&#95;", name)
    gsub(/~/, "\\&#126;", name)
    gsub(/\[/, "\\&#91;", name)
    gsub(/\]/, "\\&#93;", name)
    return "<code>" name "</code>"
  }
  /^ +[^ ]+\.go:[0-9]+: [^ ]+ requires NetBird [0-9.]+ or newer; the server under test is v[^ ]+$/ {
    since[$2] = $5
    server[$2] = $NF
  }
  /^ *--- SKIP: [^ ]+ \(/ { skipped[$3] = 1 }
  END {
    for (name in since)
      if (name in skipped) print "| " cell(name) " | " since[name] " | " server[name] " |"
  }' | LC_ALL=C sort)
if [[ -z $rows ]]; then
  echo "None."
  exit 0
fi
echo "| Test | Requires NetBird | Server under test |"
echo "| --- | --- | --- |"
echo "$rows"
