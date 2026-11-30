#!/usr/bin/env bash
# Offline checks only: no cloud, quote, KBS resource, model API or deployment.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
test_tmp="$(mktemp -d)"
export TMPDIR="$test_tmp"
trap 'rm -rf -- "$test_tmp"' EXIT
sources="$test_tmp/sources"
bash tests/replay-patches.sh "$sources"

(cd "$sources/cloud-api-adaptor/src/cloud-api-adaptor" && go test -mod=readonly ./pkg/forwarder/interceptor ./cmd/agent-protocol-forwarder ./pkg/adaptor/cloud ./pkg/podnetwork)
(cd "$sources/cloud-api-adaptor/src/cloud-providers" && go test -mod=readonly -tags=alibabacloud ./alibabacloud)
(cd "$sources/peerpod-ctrl/src/cloud-providers" && go test -mod=readonly -tags=alibabacloud ./alibabacloud)
# Compile the upstream controller packages and tests without starting envtest.
(cd "$sources/peerpod-ctrl/src/peerpod-ctrl" && go test -mod=readonly -tags=alibabacloud -run '^$' ./...)
(cd "$sources/caa-csi-block-driver" && go test -mod=readonly ./...)

helm package "$sources/caa-csi-block-driver/charts/caa-csi-block-driver" --destination "$test_tmp"
mv "$test_tmp"/caa-csi-block-driver-*.tgz "$test_tmp/caa-csi-block-driver.tgz"
CSI_CHART="$test_tmp/caa-csi-block-driver.tgz" bash tests/render-charts.sh
bash tests/run-core.sh
