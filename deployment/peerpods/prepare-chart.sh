#!/usr/bin/env bash
usage='Usage: bash deployment/peerpods/prepare-chart.sh [OUTPUT_DIR [CHART_DIR]]
Extract the locked upstream PeerPods chart; defaults to .local/charts/peerpods and HANDOFF/charts.'
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
need jq tar
chart="${1:-.local/charts/peerpods}"
cache="${2:-$HANDOFF/charts}"
archive=peerpods-0.6.0.tgz
digest=$(jq -er --arg n "$archive" '.charts[$n]' "$LOCK")
printf '%s  %s\n' "$digest" "$cache/$archive" | sha256sum -c -
mkdir -p "$chart"
tar -xzf "$cache/$archive" -C "$chart" --strip-components=1
