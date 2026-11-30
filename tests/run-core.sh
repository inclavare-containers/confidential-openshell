#!/usr/bin/env bash
# Driver, deployment and failure-path contracts. No cloud credentials or services.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
fixture="$(mktemp -d)"
trap 'rm -rf -- "$fixture"' EXIT

components/confidential-driver/check-upstream-provenance.sh
cargo fmt --all -- --check
OPENSHELL_INITDATA_FIXTURE_OUT="$fixture/initdata" cargo test --offline --locked -p openshell-driver-confidential-kubernetes
python3 tests/check-driver-initdata.py "$fixture/initdata"
(cd tests && go test -mod=readonly ./policy -count=1)
python3 -m unittest discover -s tests/contracts -v
python3 -m unittest discover -s tests/e2e -v
python3 tests/check-layout.py
