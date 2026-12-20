#!/bin/sh
# Verify that a completed reply survives exit and cannot be overwritten.
set -eu
cd "$(dirname "$0")/.."
dir=$(mktemp -d)
runner=$1
once=$2
for profile in triage observer; do
  PROFILE="$profile" JOB_ID="$profile" "$once" "$runner" examples examples/fixtures "$dir" > "$dir/$profile.stdout"
  cmp "$dir/$profile.stdout" "$dir/$profile/response.json"
  "$runner" inbox --journal "$dir/$profile/audit.jsonl" > "$dir/$profile.inbox"
done
test -s "$dir/triage.inbox"
test ! -s "$dir/observer.inbox"
grep -q '"verdict":"important"' "$dir/triage.stdout"
grep -q '"finding":"attention"' "$dir/observer.stdout"
if PROFILE=triage JOB_ID=triage "$once" "$runner" examples examples/fixtures "$dir" 2>"$dir/duplicate.log"; then exit 1; fi
cmp "$dir/triage.stdout" "$dir/triage/response.json"
if PROFILE=triage JOB_ID=invalid "$once" "$runner" examples "$dir" "$dir" 2>"$dir/missing.log"; then exit 1; fi
test -f "$dir/invalid/failed.txt"
test ! -e "$dir/invalid/response.json"
echo "Verified both profiles, output persistence, duplicate refusal and failure handling in $dir"
