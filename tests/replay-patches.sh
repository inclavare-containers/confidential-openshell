#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
destination="${1:?provide a directory for the patched checkouts}"
lock="$root/deployment/build/sources.lock.json"
mkdir -p "$destination"

for component in cloud-api-adaptor peerpod-ctrl caa-csi-block-driver; do
  source="$(jq -er --arg c "$component" '.[$c].source // $c' "$lock")"
  base="$(jq -er --arg c "$component" '.[$c].base' "$lock")"
  expected="$(jq -er --arg c "$component" '.[$c].result_tree' "$lock")"
  queue="$root/patches/$component"
  checkout="$destination/$component"

  (cd "$queue" && sha256sum -c SHA256SUMS)
  git clone --no-checkout --no-hardlinks --dissociate "$root/repos/$source" "$checkout"
  git -C "$checkout" checkout --detach "$base"
  while IFS= read -r patch; do
    [[ -n "$patch" && "$patch" != \#* ]] || continue
    git -C "$checkout" apply --index "$queue/$patch"
  done < "$queue/series"
  tree="$(git -C "$checkout" write-tree)"
  printf '%s result tree %s (expected %s)\n' "$component" "$tree" "$expected"
  test "$tree" = "$expected"
done
