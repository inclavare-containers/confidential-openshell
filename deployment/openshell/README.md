# OpenShell configuration

Files installed on the trusted host by the
[deployment guide](../../docs/deployment.md#2-prepare-the-trusted-host):

| File | Installed as |
| --- | --- |
| [`gateway.toml`](gateway.toml) | `/etc/openshell-confidential/gateway.toml` |
| [`driver.env.example`](driver.env.example) | `/etc/openshell-confidential/driver.env`, with the backend, RuntimeClass, StorageClass and images filled in |
| [`openshell-confidential-gateway.service`](openshell-confidential-gateway.service), [`openshell-confidential-driver.service`](openshell-confidential-driver.service) | `/etc/systemd/system/` |
| [`libexec/openshell-confidential/`](libexec/openshell-confidential/) | `/usr/libexec/openshell-confidential/`: policy generator, KBS policy renderer and Trustee tools |
| [`share/openshell-confidential/`](share/openshell-confidential/) | `/usr/share/openshell-confidential/`: Rego templates and platform references |
| [`gateway-rbac.yaml`](gateway-rbac.yaml) | Applied to the cluster, with the RuntimeClass name filled in |

The Gateway is the unmodified upstream binary. It loads the external driver
named `confidential` through `--compute-driver-socket`; the driver uses
Kubernetes for both roles. `OPENSHELL_CONFIDENTIAL_BACKEND` selects
`peerpods` or `native-kata` once for the whole deployment, and
`OPENSHELL_CONFIDENTIAL_RUNTIME_CLASS` names the RuntimeClass in that cluster.

Supervisors connect to the Gateway with sandbox-scoped JWTs over TLS. The
Gateway authenticates operator client certificates and rejects anonymous
requests. Operator private keys stay on the trusted host.
