# Tests

The offline suites need no cloud account, quote, KBS or model API.

| Command | Covers |
| --- | --- |
| `bash tests/run-core.sh` | Driver Rust tests (including the imported upstream ones), Go policy tests, Python contracts, e2e collector, Rust-generated initdata, document links. CI runs this. |
| `bash tests/run.sh` | Everything in `run-core.sh`, plus the replayed CAA, controller and CSI patch queues with their Go tests, and Helm rendering of the cluster charts |

Before running offline, fetch the dependencies once:

```bash
git submodule update --init
cargo fetch --locked
(cd tests && go mod download)
```

`run.sh` also needs Helm, `jq`, Kata's released `rules.rego` and the chart
archives that [render-charts.sh](render-charts.sh) names.
[replay-patches.sh](replay-patches.sh) applies each patch queue to its locked
base, checks the result tree and leaves `repos/` unchanged.

| Suite | Coverage |
| --- | --- |
| Driver | Admission, sealed resources, attempt bindings, CR UID ownership, guest egress policies, workspace identity, lifecycle and recovery |
| [`policy`](policy/) | Peer Pod AAEL and native Kata MRCONFIGID appraisal, TD HOB handling, KBS resource release and guest mount and pull denials |
| [`contracts`](contracts/) | Initdata rendering, agent policy generation, guest file permissions and workspace volumes, Kata references, Trustee admin client |
| CAA, controller, CSI | The maintained patch queues |
| [`render-charts.sh`](render-charts.sh) | PeerPods, Kata, cert-manager, Agent Sandbox and CSI manifests from upstream charts and this repository's values |
| [`e2e`](e2e/) | Coding-task oracle and OpenCode event checks |

[Acceptance probes](acceptance/README.md) run against a real deployment.
Attestation, key release, network enforcement and volume lifecycle need the
[live acceptance procedure](../docs/live-acceptance.md). Fixture digests are
never deployment references.
