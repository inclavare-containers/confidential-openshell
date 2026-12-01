# Deploy Confidential OpenShell

This guide takes you from built release artifacts to a running confidential
sandbox. Every step uses the upstream tool for that component: release
binaries, `systemctl`, `helm`, `kubectl`, the Alibaba Cloud console or `aliyun`
CLI, and the OpenShell CLI. The repository provides only the configuration
files those tools consume.

One deployment uses one Kubernetes backend:

| Backend | Where the TDX guests run | Workspace disk |
| --- | --- | --- |
| **ACK Peer Pods** | CAA creates one ECS TDX instance per role | ESSD created by the CSI driver |
| **Native Kata** | The worker's Go Kata shim starts local QEMU TDX VMs | Block PVC from your storage |

Both backends use the same guest image, confidential driver, Gateway and
Trustee. Read [architecture](architecture.md) for the trust model.

## Roles and order

| Machine | Trust | Holds |
| --- | --- | --- |
| Build machine | Trusted | Source checkout and toolchains. Only publishers need it. |
| Trusted host **T** | Trusted | CLI, Gateway, confidential driver, Trustee, operator keys |
| Kubernetes cluster and workers | Untrusted | Kata runtime, CAA or the Go shim, CSI, storage |

The build machine and T can be the same machine. Work through the sections in
order:

1. [Build the release](#1-build-the-release) (skip when you received release
   artifacts).
2. [Prepare T](#2-prepare-the-trusted-host).
3. Prepare the cluster for **one** backend:
   [ACK Peer Pods](#3a-ack-peer-pods) or [native Kata](#3b-native-kata).
4. [Connect T to the cluster](#4-connect-the-trusted-host) and start the
   services.
5. [Run a sandbox](#5-run-a-sandbox).

### Network

| From | To | Port | Purpose |
| --- | --- | --- | --- |
| Guests | T | TCP 8443 | KBS (attestation and key release) |
| Supervisor guests | T | TCP 9443 | Gateway |
| Operators | T | TCP 9443 | Gateway (CLI) |
| T | Kubernetes API | TCP 6443 | Driver and Gateway |
| Native workload guests | Pull proxy on T | TCP 3128 | Image pulls ([below](#public-images-through-a-pull-proxy)) |
| Workers, T | Public registries | TCP 443 | Image metadata and `genpolicy` layer reads |

Guests reach T by IPv4 address. Use the same address in every step below:

```bash
export HOST_IP=192.0.2.10          # T's IPv4 address reachable from guests
```

The confidential driver automatically gives each workload guest egress to
exactly the KBS address and the registry or pull proxy its images need. You do
not write NetworkPolicies.

## 1. Build the release

Publishers build five artifacts. Everything else in this guide is an upstream
release.

| Artifact | Built from | Used by |
| --- | --- | --- |
| Confidential driver | This repository (Cargo) | T, both backends |
| Guest image and boot references | CAA PodVM recipe at v0.24.0 plus [the guest overlay](../deployment/guest/) | Both backends |
| CAA image | CAA v0.24.0 plus [its patches](../patches/README.md) | ACK only |
| PeerPod controller image | CAA v0.24.0 plus its two patches | ACK only |
| CSI driver image and chart | caa-csi-block-driver `d353400e` plus its patches | ACK only |

Set `REPO` to this repository's checkout, `SRC` to a directory for the
upstream sources and `RELEASE` to the output directory. The bases and the
expected patched trees are in
[sources.lock.json](../deployment/build/sources.lock.json). Each queue applies
in `series` order with `git am`:

```bash
git -C $SRC/cloud-api-adaptor checkout v0.24.0
for p in $(cat patches/cloud-api-adaptor/series); do
  git -C $SRC/cloud-api-adaptor am "$PWD/patches/cloud-api-adaptor/$p"
done
# Repeat for patches/caa-csi-block-driver on d353400e, and apply
# patches/peerpod-ctrl/series to a second v0.24.0 checkout for the controller.
```

### Driver

```bash
git submodule update --init repos/openshell
cargo build --release --locked -p openshell-driver-confidential-kubernetes
cp target/release/openshell-driver-confidential-kubernetes $RELEASE/
```

### Guest image

Build on an Ubuntu host with Docker Buildx, `yq` v4 and `make`, in the patched
CAA checkout. Order matters: `podvm-binaries` clears the binaries tree, so the
overlay goes in afterwards.

```bash
cd $SRC/cloud-api-adaptor/src/cloud-api-adaptor/podvm
lock=$REPO/deployment/artifacts.lock.json
pause_repo=$(jq -r .pause_image.ref $lock); pause_repo=${pause_repo%@*}
pause_digest=$(jq -r .pause_image.amd64_manifest $lock)
make TEE_PLATFORM=tdx VERIFY_PROVENANCE=yes \
  PAUSE_REPO=$pause_repo@sha256 PAUSE_VERSION=${pause_digest#sha256:} podvm-binaries
```

`PAUSE_REPO` and `PAUSE_VERSION` pin the pause bundle to the locked digest.

Build the CDH ttRPC client used by the native workspace. It is not part of the
guest-components release binaries; build it from guest-components v0.23.1 with
the builder image in [the guest lock](../deployment/artifacts.lock.json):

```bash
builder=$(jq -r '.guest_components.binaries["ttrpc-cdh-tool"].builder' $REPO/deployment/artifacts.lock.json)
docker run --rm -v $SRC/guest-components:/gc -w /gc -e SOURCE_DATE_EPOCH=0 \
  -e CARGO_PROFILE_RELEASE_STRIP=symbols $builder \
  cargo build --release --locked --no-default-features --features bin,ttrpc \
  -p confidential-data-hub --bin ttrpc-cdh-tool
```

Add the overlay and the client, then build the image:

```bash
cp -a $REPO/deployment/guest/files/. resources/binaries-tree/
install -m 0644 $REPO/deployment/guest/mkosi.conf \
  mkosi.images/system/mkosi.conf.d/zz-openshell.conf
install -m 0755 $SRC/guest-components/target/release/ttrpc-cdh-tool \
  resources/binaries-tree/usr/local/bin/
make image
```

Verify the image and derive the boot references for both backends.
`/opt/openshell-guest` is the directory the native workers will install the
guest into:

```bash
sudo python3 $REPO/deployment/guest/verify-image.py build/system.raw \
  resources/binaries-tree $RELEASE/inspection $RELEASE/proof
python3 $REPO/deployment/baremetal/prepare-guest.py build/system.raw $RELEASE/kata \
  --install-dir /opt/openshell-guest > $RELEASE/guest.toml
python3 $REPO/deployment/baremetal/guest-references.py $RELEASE/proof/references.json \
  $RELEASE/guest.toml > $RELEASE/kata-guest.references.json
install -m 0644 build/podvm-ubuntu-amd64.qcow2 $RELEASE/guest.qcow2
install -m 0644 $RELEASE/proof/references.json $RELEASE/references.json
```

`verify-image.py` checks the dm-verity root, the UKI and its systemd
measurements and the final root file system. `references.json` holds the ECS
boot references; `kata-guest.references.json` and `kata/` (raw disk and UKI)
serve native Kata.

### ACK images and chart

Push the three images to a registry the cluster can pull from, and record
their digests. If that registry uses a private CA, configure containerd on the
workers to trust it
([hosts.toml](https://github.com/containerd/containerd/blob/main/docs/hosts.md)):

```bash
make -C $SRC/cloud-api-adaptor/src/cloud-api-adaptor image RELEASE_BUILD=true \
  registry=$REGISTRY RELEASE_TAGS=$TAG ARCHES=linux/amd64
make -C $SRC/peerpod-ctrl/src/peerpod-ctrl docker-build docker-push \
  BUILTIN_CLOUD_PROVIDERS=alibabacloud IMG=$REGISTRY/peerpod-ctrl:$TAG
docker buildx build --platform linux/amd64 --push \
  -t $REGISTRY/caa-csi-block-driver:$TAG $SRC/caa-csi-block-driver
helm package $SRC/caa-csi-block-driver/charts/caa-csi-block-driver -d $RELEASE
crane digest $REGISTRY/cloud-api-adaptor:$TAG-amd64   # and the other two
```

Finally record checksums for everything in `$RELEASE`:

```bash
(cd $RELEASE && sha256sum guest.qcow2 references.json kata/system.raw kata/system.efi \
  guest.toml kata-guest.references.json openshell-driver-confidential-kubernetes \
  caa-csi-block-driver-*.tgz > SHA256SUMS)
```

## 2. Prepare the trusted host

Run these steps as root on T from a checkout of this repository at the release
tag. `$RELEASE` is the directory holding the built artifacts; check it against
the publisher's `SHA256SUMS`:

```bash
cd confidential-openshell
export RELEASE=/path/to/release
(cd $RELEASE && sha256sum -c SHA256SUMS)
```

T needs systemd, Docker, Python 3.11 or later, `openssl`, `curl`, `jq`,
`zstd`, `kubectl` and `helm`. Reserve about 150 GiB of free space for the
`genpolicy` temporary directory; this was measured with the pinned Community
image.

### Install OpenShell, the driver and policy tools

Install the official OpenShell v0.1.9 CLI and Gateway. Check each archive
against the SHA-256 in [the runtime lock](../deployment/runtime/artifacts.lock.json):

```bash
lock=deployment/runtime/artifacts.lock.json
for name in gateway cli kata_tools; do
  url=$(jq -r ".downloads.$name.url" $lock)
  curl -fLo "/tmp/$name" "$url"
  echo "$(jq -r ".downloads.$name.sha256" $lock)  /tmp/$name" | sha256sum -c -
done
tar -xzf /tmp/gateway -C /usr/local/bin openshell-gateway
tar -xzf /tmp/cli -C /usr/local/bin openshell
```

Install the driver, its helpers and their policy resources, and the official
Kata `genpolicy` tools:

```bash
install -m 0755 "$RELEASE/openshell-driver-confidential-kubernetes" /usr/local/bin/
cp -r deployment/openshell/libexec/openshell-confidential /usr/libexec/
cp -r deployment/openshell/share/openshell-confidential /usr/share/
install -d /opt/openshell/kata-policy
zstd -dc /tmp/kata_tools | tar -xf - -C /opt/openshell/kata-policy --strip-components=4 \
  ./opt/kata/bin/genpolicy
zstd -dc /tmp/kata_tools | tar -xf - -C /opt/openshell/kata-policy --strip-components=6 \
  ./opt/kata/share/defaults/kata-containers/rules.rego \
  ./opt/kata/share/defaults/kata-containers/genpolicy-settings.json
```

Create the service account and directories:

```bash
useradd --system --home-dir /var/lib/openshell-confidential \
  --shell /usr/sbin/nologin openshell-gateway
install -d -m 0750 -g openshell-gateway /etc/openshell-confidential
install -d -m 0750 -g openshell-gateway /var/lib/openshell-confidential
install -d -m 0700 -o openshell-gateway -g openshell-gateway \
  /var/lib/openshell-confidential/data /var/lib/openshell-confidential/driver
```

### Run Trustee

Skip this section if you use an existing Trustee that this deployment may own
the resource policy of. In that case, set `KBS_URL` and `KBS_CA` to its HTTPS
endpoint and CA, and provide its admin key as
`/etc/openshell-confidential/trustee-admin.key`.

Create a CA, a KBS server certificate for `$HOST_IP` and the attestation
token signer:

```bash
install -d -m 0750 -g openshell-gateway /etc/trustee /etc/trustee/tls
cd /etc/trustee/tls
c=$OLDPWD/deployment/trustee/certificates
openssl req -x509 -new -nodes -newkey rsa:3072 -sha256 -days 3650 \
  -keyout ca.key -config $c/ca.cnf -out ca.pem
openssl req -new -nodes -newkey rsa:3072 -keyout server.key \
  -subj /CN=confidential-openshell-trustee -out server.csr
sed "s/TRUSTED_SERVICE_IP/$HOST_IP/g" $c/server.example.ext > server.ext
openssl x509 -req -sha256 -days 825 -in server.csr -CA ca.pem -CAkey ca.key \
  -CAcreateserial -extfile server.ext -out server.pem
openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -keyout as-token.key -subj /CN=confidential-openshell-attestation-signer \
  -out as-token.csr
openssl x509 -req -sha256 -days 825 -in as-token.csr -CA ca.pem -CAkey ca.key \
  -CAcreateserial -extfile $c/as-token.ext -out as-token.pem
cat server.pem ca.pem > server-chain.pem
cat as-token.pem ca.pem > as-token-chain.pem
openssl x509 -in as-token.pem -pubkey -noout > as-token-public.pem
chmod 0600 *.key && cd $OLDPWD
```

Create the administrator key the driver uses for the Trustee admin API, then
install the configuration, storage and the two units that run the official AS
and KBS images:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -out /etc/openshell-confidential/trustee-admin.key
chgrp openshell-gateway /etc/openshell-confidential/trustee-admin.key
chmod 0640 /etc/openshell-confidential/trustee-admin.key
openssl pkey -in /etc/openshell-confidential/trustee-admin.key -pubout \
  -out /etc/trustee/admin-public.pem
install -m 0600 deployment/trustee/kbs-config.example.toml /etc/trustee/kbs-config.toml
install -m 0600 deployment/trustee/as-config.json /etc/trustee/as-config.json
install -d -m 0700 /opt/trustee/attestation-service/storage/attestation_service_policy \
  /opt/trustee/kbs/storage/kbs
printf 'package policy\ndefault allow = false\n' \
  > /opt/trustee/kbs/storage/kbs/resource-policy.rego
printf 'TRUSTEE_AS_IMAGE=%s\nTRUSTEE_KBS_IMAGE=%s\n' \
  "$(jq -r .images.trustee_as $lock)" "$(jq -r .images.trustee_kbs $lock)" \
  > /etc/trustee/images.env
install -m 0644 deployment/trustee/units/as.service deployment/trustee/units/kbs.service \
  /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now as.service kbs.service
```

KBS refuses anonymous requests:

```bash
export KBS_URL=https://$HOST_IP:8443 KBS_CA=/etc/trustee/tls/ca.pem
curl --cacert $KBS_CA --retry 30 --retry-connrefused --retry-delay 1 \
  -s -o /dev/null -w '%{http_code}\n' \
  $KBS_URL/kbs/v0/resource/default/bootstrap/anonymous-check   # 401
```

Save the driver's Trustee client settings:

```bash
python3 /usr/libexec/openshell-confidential/configure-client.py \
  --url $KBS_URL --ca $KBS_CA --admin-key /etc/openshell-confidential/trustee-admin.key
```

### Write the base initdata

The base initdata tells guests where KBS is. It is measured into every guest,
so generate it once per deployment:

```bash
python3 deployment/guest/render-guest-initdata.py --kbs-url $KBS_URL --kbs-ca $KBS_CA \
  > /etc/openshell-confidential/guest-initdata-base.toml
```

If the guests pull images from a registry with a private CA, add
`--registry-ca /path/to/ca.pem` here and set `OPENSHELL_KATA_POLICY_REGISTRY_CA`
to the same file in `driver.env`, so `genpolicy` on T trusts it too.

For native Kata with public images, add `--image-pull-proxy
http://$HOST_IP:3128` (see [pull proxy](#public-images-through-a-pull-proxy)).
The ACK backend may use the same option when its PodVMs have no direct
internet egress.

### Create the Gateway identity

```bash
openshell-gateway generate-certs --output-dir /var/lib/openshell-confidential/tls \
  --server-san $HOST_IP
chgrp -R openshell-gateway /var/lib/openshell-confidential/tls
cd /var/lib/openshell-confidential/tls
chmod 0750 . server jwt && chmod 0700 client
chmod 0640 server/tls.key jwt/signing.pem && cd $OLDPWD
install -m 0640 -g openshell-gateway deployment/openshell/gateway.toml \
  /etc/openshell-confidential/gateway.toml
```

The operator client key under `tls/client/` never leaves T.

## 3a. ACK Peer Pods

Use an ACK Pro cluster with containerd, the Terway network plugin with
NetworkPolicy enabled, and RRSA enabled. Create it in the console or reuse an
existing one. Kubernetes 1.36.6-aliyun.1 with containerd 2.3.6 was verified.

### Cluster network and kubeconfig

In the same VPC, choose a vSwitch and security group for PodVMs in a zone that
offers TDX instances (`ecs.g9i` in Beijing Zone I was verified). Allow the
workers and PodVMs to reach each other, and PodVMs to reach T on 8443 and
9443. Then fetch an administrator kubeconfig that T can use:

```bash
aliyun cs DescribeClusterUserKubeconfig --ClusterId $CLUSTER_ID \
  --PrivateIpAddress true | jq -r .config > /root/cluster-admin.kubeconfig
export KUBECONFIG=/root/cluster-admin.kubeconfig
```

### PodVM image

Reuse an approved image in the region, or import the release QCOW2. Upload it
to a private OSS bucket in the same region, then import it with UEFI boot:

```bash
aliyun oss cp "$RELEASE/guest.qcow2" oss://$BUCKET/guest.qcow2
aliyun ecs ImportImage --force --version 2014-05-26 --RegionId $REGION \
  --Architecture x86_64 --OSType linux \
  --Platform Ubuntu --BootMode UEFI --Features.NvmeSupport supported \
  --DiskDeviceMapping.1.OSSBucket $BUCKET --DiskDeviceMapping.1.OSSObject guest.qcow2 \
  --DiskDeviceMapping.1.Format QCOW2 --DiskDeviceMapping.1.DiskImageSize 20 \
  --ImageName confidential-openshell-podvm
```

Import needs the `AliyunECSImageImportDefaultRole`
([ImportImage](https://help.aliyun.com/en/ecs/developer-reference/api-ecs-2014-05-26-importimage)).
When the image is `Available`, check that the zone accepts a TDX launch:

```bash
aliyun ecs RunInstances --DryRun true --RegionId $REGION --ZoneId $ZONE \
  --InstanceType ecs.g9i.xlarge --ImageId $IMAGE_ID --VSwitchId $PODVM_VSWITCH \
  --SecurityGroupId $PODVM_SG --SecurityOptions.ConfidentialComputingMode TDX
```

A `DryRunOperation` response means the parameters are accepted.

### Runtime identities

CAA and the PeerPod controller share one RAM role; the CSI driver has its own.
Fill in the four [templates](../deployment/ack/ram/) with the region, account
ID, cluster ID, OIDC issuer and provider ARN and PodVM vSwitch, then create and
attach them in the RAM console or with:

```bash
aliyun ram CreateRole --RoleName $CAA_ROLE --AssumeRolePolicyDocument "$(cat caa-trust.json)"
aliyun ram CreatePolicy --PolicyName $CAA_ROLE --PolicyDocument "$(cat caa-permissions.json)"
aliyun ram AttachPolicyToRole --PolicyType Custom --PolicyName $CAA_ROLE --RoleName $CAA_ROLE
# Repeat with csi-trust.json and csi-permissions.json for $CSI_ROLE.
```

### Worker settings

Label each worker that may host Peer Pods, and raise the kubelet runtime
request timeout so a PodVM can finish booting:

```bash
kubectl label node $NODE node.kubernetes.io/worker= --overwrite
```

Add the kubelet argument `--runtime-request-timeout=600s` on each worker. ACK
workers read extra kubelet arguments from
`/etc/kubernetes/kubelet-customized-args.conf`; append it to
`KUBELET_CUSTOMIZED_ARGS` there and run `systemctl restart kubelet`. Put the
same change in the node pool's user data so new nodes get it. Confirm it on
each node:

```bash
kubectl get --raw /api/v1/nodes/$NODE/proxy/configz | jq .kubeletconfig.runtimeRequestTimeout
```

### cert-manager and PeerPods

The PeerPods webhook needs cert-manager:

```bash
helm upgrade --install cert-manager \
  https://charts.jetstack.io/charts/cert-manager-v1.20.3.tgz \
  -n cert-manager --create-namespace \
  -f deployment/peerpods/cert-manager-values.json --wait
```

Copy [the PeerPods values](../deployment/peerpods/peerpods-values.example.yaml)
and replace its placeholders: the CAA and controller image repositories and
digests from `$RELEASE`, the RAM role, OIDC provider, ImageID, region,
vSwitch, security group and cluster ID. Set `INITDATA` to the base initdata:

```bash
gzip -nc /etc/openshell-confidential/guest-initdata-base.toml | base64 -w0
```

Install the upstream chart, which also deploys Kata and the webhook:

```bash
helm upgrade --install peerpods \
  oci://ghcr.io/confidential-containers/cloud-api-adaptor/charts/peerpods \
  --version 0.6.0 -n confidential-containers-system --create-namespace \
  -f peerpods-values.yaml
kubectl -n confidential-containers-system patch deploy peerpodctrl-controller-manager \
  --type strategic --patch-file deployment/peerpods/peerpod-controller-rrsa.patch.yaml
kubectl label runtimeclass kata-remote openshell.ai/sandbox-attachable=true --overwrite
```

The patch mounts the RRSA token in the controller, which the 0.6.0 chart does
not template.

### Workspace CSI driver

Copy [the CSI values](../deployment/peerpods/csi-values.example.yaml), fill in
the region, zone (the PodVM zone), cluster ID, CSI role and the CSI image
digest, then install the chart built from the patched source:

```bash
kubectl -n confidential-containers-system wait --for=condition=Available \
  deploy --all --timeout=10m
kubectl create namespace caa-csi-block
helm upgrade --install caa-csi-block $RELEASE/caa-csi-block-driver-*.tgz \
  -n confidential-containers-system -f csi-values.yaml --wait
kubectl -n caa-csi-block rollout status ds/caa-csi-block
```

The StorageClass uses `cloud_essd` at `PL0` and does not allow expansion.

Set `RUNTIME_CLASS=kata-remote` in the shell on T and continue with
[connecting T](#4-connect-the-trusted-host) using:

| `driver.env` key | ACK value |
| --- | --- |
| `OPENSHELL_CONFIDENTIAL_BACKEND` | `peerpods` |
| `OPENSHELL_CONFIDENTIAL_RUNTIME_CLASS` | `kata-remote` |
| `OPENSHELL_K8S_WORKSPACE_STORAGE_CLASS` | the CSI StorageClass name |
| `OPENSHELL_KATA_OCI_VERSION` | `1.3.0` (containerd 2.x) |

## 3b. Native Kata

Use a Kubernetes cluster whose CNI enforces NetworkPolicy, and one or more
TDX-capable bare-metal workers.

### TDX workers

Prepare each worker with the
[CoCo TDX host guide](https://confidentialcontainers.org/docs/getting-started/prerequisites/hardware/tdx/):
TDX-enabled firmware, host kernel and KVM, and the quote generation service.
The firmware must load the TDX module before the kernel starts; an upstream
kernel initializes it but does not load it, and enables TDX in KVM only with
`kvm_intel.tdx=1`. Check that `/sys/module/kvm_intel/parameters/tdx` reads
`Y` and that `systemctl status qgsd` is active.

### Guest artifacts

The release already contains the native boot disk and UKI under `kata/`, and
the matching `guest.toml`, prepared for the install directory
`/opt/openshell-guest`. Copy them to that path on every TDX worker:

```bash
rsync -a $RELEASE/kata/ $WORKER:/opt/openshell-guest/
```

### Kata runtime

Install the upstream kata-deploy chart with the guest drop-in. Set
`K8S_DISTRIBUTION` to the chart's name for your distribution: `k8s`, or `k3s`,
`rke2` or `k0s` for distributions that manage their own containerd template.
K3s v1.35.5+k3s1 with containerd 2.2.3-k3s1 was verified; it loads the chart's
containerd drop-ins by itself.

```bash
K8S_DISTRIBUTION=k3s
helm upgrade --install coco \
  oci://ghcr.io/kata-containers/kata-deploy-charts/kata-deploy --version 4.4.0 \
  -n coco-system --create-namespace -f deployment/baremetal/kata-values.yaml \
  --set k8sDistribution=$K8S_DISTRIBUTION \
  --set-file shims.qemu-tdx.dropIn=$RELEASE/guest.toml
until kubectl -n coco-system rollout status daemonset/kata-deploy --timeout=10m; do
  sleep 10
done
kubectl label runtimeclass kata-qemu-tdx openshell.ai/sandbox-attachable=true --overwrite
```

Changing the containerd configuration restarts the runtime, and on K3s the
whole K3s service, so the API can drop briefly; the loop waits it out.

### Workspace storage

The driver needs a StorageClass with `volumeBindingMode: Immediate` that
provides raw `Block` volumes. With no storage provider, use one blank disk per
workspace through a static local PV: fill in
[the example](../deployment/baremetal/local-block-storage.example.yaml) with
the disk's `/dev/disk/by-id` path, size and worker name, then:

```bash
kubectl apply -f local-block-storage.yaml
```

A local PV keeps data on that worker only.

### Public images through a pull proxy

Native Kata guests pull images on the Pod network before any DNS is
available, and a NetworkPolicy can only allow IP addresses. Run a CONNECT
proxy on T and point the base initdata at it, as shown in
[base initdata](#write-the-base-initdata):

```bash
# Install the squid package from your distribution, then:
install -m 0644 deployment/guest/squid-image-pull.example.conf /etc/squid/squid.conf
squid -k parse && systemctl restart squid
```

The example allows only `ghcr.io` and `pkg-containers.githubusercontent.com`,
which serve the default images. Add the registry and download hosts of any
other image you use. The allow list is shared by all sandboxes. TLS to the
registry stays end to end, and image digests are pinned in the measured
policy.

Set `RUNTIME_CLASS=kata-qemu-tdx` in the shell on T and continue with
[connecting T](#4-connect-the-trusted-host) using:

| `driver.env` key | Native value |
| --- | --- |
| `OPENSHELL_CONFIDENTIAL_BACKEND` | `native-kata` |
| `OPENSHELL_CONFIDENTIAL_RUNTIME_CLASS` | `kata-qemu-tdx` |
| `OPENSHELL_K8S_WORKSPACE_STORAGE_CLASS` | your Immediate Block StorageClass |
| `OPENSHELL_KATA_OCI_VERSION` | the workers' containerd OCI version (`1.3.0` on the verified K3s) |

## 4. Connect the trusted host

### Cluster components and Gateway access

Run the `kubectl` commands in this section with a cluster administrator
context. Install Agent Sandbox, pinned to the upstream controller digest:

```bash
kubectl apply --server-side -k deployment/agent-sandbox
kubectl -n agent-sandbox-system rollout status deploy/agent-sandbox-controller
```

Grant the Gateway its restricted service account, with your RuntimeClass in
[the RBAC file](../deployment/openshell/gateway-rbac.yaml), then create a
kubeconfig for the account:

```bash
kubectl create namespace openshell
sed "s/REPLACE_WITH_RUNTIME_CLASS/$RUNTIME_CLASS/" deployment/openshell/gateway-rbac.yaml \
  | kubectl apply -f -
kc=/etc/openshell-confidential/kubeconfig
kubectl -n openshell get secret openshell-gateway-token -o jsonpath='{.data.ca\.crt}' \
  | base64 -d > /etc/openshell-confidential/cluster-ca.pem
kubectl --kubeconfig $kc config set-cluster cluster --embed-certs \
  --server "$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')" \
  --certificate-authority /etc/openshell-confidential/cluster-ca.pem
kubectl --kubeconfig $kc config set-credentials openshell-gateway --token "$(kubectl \
  -n openshell get secret openshell-gateway-token -o jsonpath='{.data.token}' | base64 -d)"
kubectl --kubeconfig $kc config set-context openshell --cluster cluster \
  --user openshell-gateway --namespace openshell
kubectl --kubeconfig $kc config use-context openshell
chgrp openshell-gateway $kc && chmod 0640 $kc
```

### Register the boot references

Trustee releases keys only to guests whose boot measurements match the
release. Register the boot references for your backend; the platform
references for the backend are installed with the driver:

```bash
python3 /usr/libexec/openshell-confidential/register-references.py \
  --backend $BACKEND --references $BOOT_REFERENCES
```

Use `$RELEASE/references.json` for `peerpods` and
`$RELEASE/kata-guest.references.json` for `native-kata`.

### Configure and start the services

Copy [the driver settings](../deployment/openshell/driver.env.example) to
`/etc/openshell-confidential/driver.env` and fill in the backend values from
section 3, `HOST_IP`, and the four images. The defaults run the public images
from the [runtime lock](../deployment/runtime/artifacts.lock.json):

```bash
jq -r '.images | "WORKLOAD_IMAGE=\(.workload)\nSANDBOX_IMAGE=\(.sandbox)\nSUPERVISOR_IMAGE=\(.supervisor)\nPAUSE_IMAGE=\(.pause)"' \
  deployment/runtime/artifacts.lock.json
```

Then start the driver and Gateway:

```bash
chgrp openshell-gateway /etc/openshell-confidential/driver.env
chmod 0640 /etc/openshell-confidential/driver.env
install -m 0644 deployment/openshell/openshell-confidential-driver.service \
  deployment/openshell/openshell-confidential-gateway.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now openshell-confidential-driver openshell-confidential-gateway
curl -fsS --retry 30 --retry-connrefused --retry-delay 1 http://127.0.0.1:17671/readyz
```

### Log in

Register T's own CLI with the operator identity:

```bash
export XDG_CONFIG_HOME=/var/lib/openshell-confidential/cli-config
export OPENSHELL_LOCAL_TLS_DIR=/var/lib/openshell-confidential/tls
openshell gateway add --name confidential --local https://$HOST_IP:9443
openshell whoami
```

## 5. Run a sandbox

Follow [run your first agent](first-agent.md). It creates an OpenCode, Codex
or Claude Code sandbox; attestation and the encrypted workspace are set up
automatically. With native Kata and the pinned Community image, add
`--memory 16Gi` to `openshell sandbox create`.

To check key release yourself, run the
[live release probe](../tests/acceptance/check-live-release.py) on T. Each
role reads its own resources, the other role's resources are denied, and a
stopped sandbox's credentials stop working.

## Limitations

- Guests reach KBS, the Gateway and the pull proxy by IPv4 address.
- Native Kata guests share the Pod network with their containers. The
  driver's NetworkPolicy therefore applies to the whole workload guest. The
  in-guest OpenShell broker constrains agent egress.
- The pull proxy's allow list is shared by all sandboxes. Its granularity is
  the destination host, not the repository or digest.
- The workspace uses an embedded LUKS2 header. CDH does not authenticate the
  header before opening the disk. See
  [persistent workspace](architecture.md#persistent-workspace).
- A local PV recovers only on the same worker. After a worker reboot or Pod
  replacement, run `openshell sandbox stop NAME` and `openshell sandbox start
  NAME`.
