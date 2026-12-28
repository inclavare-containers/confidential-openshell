# Confidential OpenShell

Run OpenShell coding agents in Intel TDX guests with attestation-gated
credentials and encrypted persistent workspaces. Each deployment selects one
Kubernetes backend for its supervisor and workload guests.

| Backend | Guest launch | Workspace |
| --- | --- | --- |
| ACK Peer Pods | CAA starts a separate ECS TDX VM for each role. | CSI attaches an ESSD; APF and CDH open it in the workload guest. |
| Native Kata on bare metal | The worker's Go Kata shim starts local QEMU TDX VMs. | A sidecar holds a Block PVC; a guest service opens it through CDH. |

Both use the same verified UKI and root file system, the official OpenShell
v0.1.9 CLI and Gateway, the confidential driver and Trustee. Run the control
plane on a trusted system reachable from the guests. Treat the Kubernetes
workers, including the bare-metal host, as untrusted.

See the [release notes](releases/) for versioned features, component versions
and deployment limitations.

Start with the [deployment guide](docs/deployment.md). It builds the release
and deploys either backend with upstream tools: release binaries, Helm,
kubectl and systemd. Then [run your first agent](docs/first-agent.md). See
[architecture](docs/architecture.md) for the trust boundaries and
[operations](docs/operations.md) for backup, updates and retirement.

| Component | Source and integration |
| --- | --- |
| Gateway, CLI and supervisor | Unmodified official OpenShell v0.1.9 |
| AA, CDH and Trustee | Official guest-components v0.23.1 and Trustee v0.23.0 |
| Guest | CAA v0.24.0 Ubuntu mkosi recipe plus [an overlay](deployment/guest/) |
| Confidential driver | External ComputeDriver derived from the pinned Kubernetes driver; local code seals and authorizes bootstrap and workspace resources |
| CAA, PeerPod controller and CSI (ACK only) | Upstream sources with [maintained patch queues](patches/README.md) |
| Native Kata | Official Kata 4.4.0, unmodified |
| Coding harnesses | Unmodified, digest-pinned OpenShell Community image with OpenCode, Codex and Claude Code |

The trusted domain holds the CLI, Gateway, driver, Trustee and their
authorization state. Guest attestation gates KBS release of launch credentials
and workspace keys; native TLS and JWT then authenticate the credential holders.
Provider credentials reach the attested supervisor at runtime; the inference
API itself is outside the confidential boundary.

| Directory | Contents |
| --- | --- |
| `components/` | The confidential driver |
| `deployment/` | Source and artifact locks, configuration files, values and policy templates consumed by the guide |
| `patches/`, `repos/` | Ordered patch queues and the pinned upstream sources |
| `docs/`, `tests/` | Guides and [tests](tests/README.md) |

Source identities are in the [source lock](deployment/build/sources.lock.json)
and release identities in the [guest](deployment/artifacts.lock.json) and
[runtime](deployment/runtime/artifacts.lock.json) locks. The
[driver provenance](components/confidential-driver/UPSTREAM.md) records its
local delta. `bash tests/run.sh` runs the offline suite. Keep credentials,
authorization state and private evidence out of source and release artifacts.
