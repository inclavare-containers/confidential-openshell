#!/usr/bin/env bash
usage='Usage: bash deployment/build/fetch-inputs.sh
Fetch the fixed upstream sources and Helm inputs; prepare separate, verified patch trees.'
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
need git jq curl helm sha256sum python3
git submodule update --init repos/openshell repos/cloud-api-adaptor repos/caa-csi-block-driver
mkdir -p artifacts/cache/helm
CHART_CACHE="$ROOT/artifacts/cache/helm"
kata_chart=kata-deploy-4.4.0.tgz
download "https://github.com/kata-containers/kata-containers/releases/download/4.4.0/$kata_chart" \
    "$(jq -er --arg n "$kata_chart" '.charts[$n]' "$LOCK")" "$CHART_CACHE/$kata_chart"
peerpods_version=0.6.0
peerpods_chart="peerpods-$peerpods_version.tgz"
if ! checked "$(jq -er --arg n "$peerpods_chart" '.charts[$n]' "$LOCK")" "$CHART_CACHE/$peerpods_chart"; then
    helm pull oci://ghcr.io/confidential-containers/cloud-api-adaptor/charts/peerpods \
        --version "$peerpods_version" --destination "$CHART_CACHE"
fi
(cd "$CHART_CACHE" && jq -r '.charts | to_entries[] | "\(.value)  \(.key)"' "$LOCK" | sha256sum -c -)
for component in cloud-api-adaptor caa-csi-block-driver peerpod-ctrl; do
    bash deployment/build/prepare-sources.sh "$component"
done
python3 deployment/build/package-csi-chart.py
printf 'Source trees and charts ready. Original repos/ checkouts are unchanged.\n'
