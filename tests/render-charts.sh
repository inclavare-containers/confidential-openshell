#!/usr/bin/env bash
# Render prefetched upstream releases and the packaged patched CSI chart.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cache="${PEERPODS_CHART_CACHE:-$root/artifacts/cache/helm}"
csi_chart="${CSI_CHART:-$root/artifacts/charts/caa-csi-block-driver.tgz}"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
cd "$root"

# Fill the image placeholders in copies of the deployment examples.
digest="$(printf '%064d' 1)"
sed -e 's|CAA_IMAGE_REPOSITORY|ghcr.io/example/cloud-api-adaptor|g' \
  -e "s|PATCHED_CAA_IMAGE_SHA256|$digest|g" \
  -e 's|PEERPOD_CONTROLLER_IMAGE_REPOSITORY|ghcr.io/example/peerpod-ctrl|g' \
  -e "s|PATCHED_PEERPOD_CONTROLLER_IMAGE_SHA256|$digest|g" \
  deployment/peerpods/peerpods-values.example.yaml > "$tmp/peerpods-values.yaml"
sed -e 's|PRIVATE_REGISTRY|ghcr.io/example|g' -e "s|PATCHED_CSI_IMAGE_SHA256|$digest|g" \
  deployment/peerpods/csi-values.example.yaml > "$tmp/csi-values.yaml"

namespace=confidential-containers-system
helm template peerpods "$cache/peerpods-0.6.0.tgz" --namespace "$namespace" \
  --values "$tmp/peerpods-values.yaml" > "$tmp/peerpods.yaml"
helm template caa-csi-block "$csi_chart" --namespace "$namespace" \
  --values "$tmp/csi-values.yaml" > "$tmp/csi.yaml"
helm template cert-manager "$cache/cert-manager-v1.20.3.tgz" --namespace cert-manager \
  --values deployment/peerpods/cert-manager-values.json > "$tmp/cert-manager.yaml"
helm template coco "$cache/kata-deploy-4.4.0.tgz" --namespace coco-system \
  --values deployment/baremetal/kata-values.yaml > "$tmp/kata.yaml"

# Use the prefetched official manifest as the Kustomization's resource offline.
mkdir "$tmp/agent-sandbox"
cp "$cache/sandbox.yaml" "$tmp/agent-sandbox/sandbox.yaml"
sandbox_url=$(jq -r '.downloads.agent_sandbox_manifest.url' deployment/runtime/artifacts.lock.json)
sed "s|$sandbox_url|sandbox.yaml|" deployment/agent-sandbox/kustomization.yaml > "$tmp/agent-sandbox/kustomization.yaml"
kubectl kustomize "$tmp/agent-sandbox" > "$tmp/agent-sandbox.yaml"

python3 - "$tmp" "$digest" <<'PY'
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib

import yaml


def load(path):
    return [doc for doc in yaml.safe_load_all(path.read_text()) if doc]


def resource(resources, kind, name):
    [obj] = [obj for obj in resources if obj['kind'] == kind and obj['metadata']['name'] == name]
    return obj


def named(items):
    return {item['name']: item for item in items}


def image_digest(image):
    match = re.fullmatch(r'(.+?)(?::[^/:]+)?@(sha256:[a-f0-9]{64})', image)
    assert match, f'expected an image pinned by digest: {image}'
    return '@'.join(match.groups())


def images(resources):
    refs = set()
    for obj in resources:
        if obj['kind'] in {'DaemonSet', 'Deployment', 'Job'}:
            pod = obj['spec']['template']['spec']
            for field in ('initContainers', 'containers'):
                refs.update(image_digest(container['image']) for container in pod.get(field, []))
    return refs


def trust_subjects(role):
    trust = json.loads(Path(f'deployment/ack/ram/{role}-trust.example.json').read_text())
    return trust['Statement'][0]['Condition']['StringEquals']['oidc:sub']


def service_account(resources, workload):
    pod = workload['spec']['template']['spec']
    sa = resource(resources, 'ServiceAccount', pod['serviceAccountName'])
    assert sa['metadata']['namespace'] == workload['metadata']['namespace']
    return sa['metadata']


def subject(sa):
    return 'system:serviceaccount:' + sa['namespace'] + ':' + sa['name']


def check_rrsa(pod, container):
    volumes = named(pod['volumes'])
    mounts = named(container['volumeMounts'])
    sources = volumes['rrsa-oidc-token']['projected']['sources']
    tokens = (source['serviceAccountToken'] for source in sources if 'serviceAccountToken' in source)
    assert any(token.get('audience') == 'sts.aliyuncs.com' and token['path'] == 'token' for token in tokens)
    mount = mounts['rrsa-oidc-token']
    assert mount['readOnly'] is True and mount['mountPath'] == token_dir


tmp = Path(sys.argv[1])
digest = sys.argv[2]
locked = json.loads(Path('deployment/runtime/artifacts.lock.json').read_text())['images']
kata_images = {locked['kata_deploy'], locked['kata_kubectl']}
token_dir = '/var/run/secrets/ack.alibabacloud.com/rrsa-tokens'

ack = load(tmp / 'peerpods.yaml')
caa = resource(ack, 'DaemonSet', 'cloud-api-adaptor-daemonset')
kata = resource(ack, 'DaemonSet', 'kata-deploy')
for daemonset in (caa, kata):
    assert daemonset['spec']['template']['spec']['nodeSelector'] == {'node.kubernetes.io/worker': ''}
assert resource(ack, 'RuntimeClass', 'kata-remote')['handler'] == 'kata-remote'
kata_env = named(kata['spec']['template']['spec']['containers'][0]['env'])
assert kata_env['EXPERIMENTAL_FORCE_GUEST_PULL_X86_64']['value'] == 'remote'
remote = resource(ack, 'ConfigMap', 'kata-deploy-custom-configs')['data']['dropin-remote.toml']
profile = tomllib.loads(remote)
assert profile['hypervisor']['remote']['shared_fs'] == 'none'
assert profile['runtime']['create_container_timeout'] == 600
cri = resource(ack, 'ConfigMap', 'kata-deploy-containerd-user-dropin')['data']['containerd-user-dropin.toml']
assert tomllib.loads(cri)['plugins']['io.containerd.cri.v1.images']['pinned_images']['sandbox'] == locked['pause']

controller = resource(ack, 'Deployment', 'peerpodctrl-controller-manager')
caa_sa, controller_sa = (service_account(ack, workload) for workload in (caa, controller))
assert {subject(caa_sa), subject(controller_sa)} == set(trust_subjects('caa'))
for sa in (caa_sa, controller_sa):
    assert sa['annotations']['pod-identity.alibabacloud.com/role-name'] == 'CAA_RAM_ROLE_NAME'
caa_config = resource(ack, 'ConfigMap', 'peer-pods-cm')['data']
assert caa_config['ALIBABA_CLOUD_ROLE_ARN'] == 'CAA_RAM_ROLE_ARN'
assert caa_config['ALIBABA_CLOUD_OIDC_PROVIDER_ARN'] == 'ACK_OIDC_PROVIDER_ARN'
assert caa_config['ALIBABA_CLOUD_OIDC_TOKEN_FILE'] == f'{token_dir}/token'
assert caa_config['PAUSE_IMAGE'] == locked['pause']
assert not any('ACCESS_KEY' in key for key in caa_config)
caa_pod = caa['spec']['template']['spec']
check_rrsa(caa_pod, named(caa_pod['containers'])['cloud-api-adaptor-con'])
patched = subprocess.check_output([
    'kubectl', 'patch', '--local', '-f', '-', '--type=strategic', '-o', 'yaml',
    '--patch-file', 'deployment/peerpods/peerpod-controller-rrsa.patch.yaml',
], input=yaml.safe_dump(controller), text=True)
controller_pod = yaml.safe_load(patched)['spec']['template']['spec']
manager = named(controller_pod['containers'])['manager']
assert any(ref.get('configMapRef', {}).get('name') == 'peer-pods-cm' for ref in manager['envFrom'])
check_rrsa(controller_pod, manager)

# Digest of the webhook image shipped with PeerPods 0.6.0.
webhook_image = ('ghcr.io/confidential-containers/peer-pods-webhook@'
                 'sha256:d65da3d830df15a0372dce00e83cc361c4036dd6aa016cb066965d9f530daa69')
assert images(ack) == kata_images | {
    webhook_image, f'ghcr.io/example/cloud-api-adaptor@sha256:{digest}', f'ghcr.io/example/peerpod-ctrl@sha256:{digest}',
}

csi = load(tmp / 'csi.yaml')
node = resource(csi, 'DaemonSet', 'caa-csi-block')
assert not any(obj['kind'] in ('Deployment', 'PersistentVolumeClaim') for obj in csi)
assert node['metadata']['namespace'] == 'caa-csi-block'
csi_pod = node['spec']['template']['spec']
sa = service_account(csi, node)
assert subject(sa) == trust_subjects('csi')
binding = resource(csi, 'ClusterRoleBinding', 'caa-csi-block')
assert binding['subjects'] == [{'kind': 'ServiceAccount', 'name': sa['name'], 'namespace': sa['namespace']}]
containers = named(csi_pod['containers'])
assert set(containers) == {'csi-provisioner', 'node-driver-registrar', 'caa-csi-block-driver'}
driver = containers['caa-csi-block-driver']
assert '--nodeid=$(KUBE_NODE_NAME)' in driver['args']
assert not any(arg.startswith('--component=') for arg in driver['args'])
assert '--leader-election=true' in containers['csi-provisioner']['args']
check_rrsa(csi_pod, driver)
for name in ('csi-provisioner', 'node-driver-registrar'):
    assert 'rrsa-oidc-token' not in named(containers[name]['volumeMounts'])
env = {item['name']: item.get('value') for item in driver['env']}
assert env['CSI_CLOUD_PROVIDER'] == 'alibabacloud'
assert env['ALIBABA_CLOUD_ROLE_ARN'] == 'CSI_RAM_ROLE_ARN'
assert env['ALIBABA_CLOUD_OIDC_PROVIDER_ARN'] == 'ACK_OIDC_PROVIDER_ARN'
assert env['ALIBABA_CLOUD_OIDC_TOKEN_FILE'] == f'{token_dir}/token'
assert not any('ACCESS_KEY' in key for key in env)
volumes = named(csi_pod['volumes'])
mounts = named(driver['volumeMounts'])
assert volumes['csi-data']['hostPath']['path'] == mounts['csi-data']['mountPath'] == '/var/lib/caa-csi-block'
assert mounts['bootstrap-params']['mountPath'] == '/etc/caa-csi-block'
assert mounts['bootstrap-params']['readOnly'] is True
assert env['CSI_BOOTSTRAP_PARAMS_FILE'] == '/etc/caa-csi-block/bootstrap-params.json'
config = resource(csi, 'ConfigMap', volumes['bootstrap-params']['configMap']['name'])
expected = {'cloudProvider': 'alibabacloud', 'region': 'REGION', 'zoneId': 'ZONE', 'clusterId': 'ACK_CLUSTER_ID'}
assert json.loads(config['data']['bootstrap-params.json']) == expected
storage = resource(csi, 'StorageClass', 'alicloud-disk-essd-peerpod')
csi_driver = resource(csi, 'CSIDriver', 'caa-csi-block.csi.confidentialcontainers.io')
assert storage['provisioner'] == csi_driver['metadata']['name']
assert storage['allowVolumeExpansion'] is False
assert (storage['volumeBindingMode'], storage['reclaimPolicy']) == ('Immediate', 'Delete')
assert expected.items() <= storage['parameters'].items()
assert images(csi) == {
    locked['csi_provisioner'],
    locked['csi_node_registrar'],
    f'ghcr.io/example/openshell/caa-csi-block-driver@sha256:{digest}',
}

native = load(tmp / 'kata.yaml')
assert resource(native, 'RuntimeClass', 'kata-qemu-tdx')['handler'] == 'kata-qemu-tdx'
assert images(native) == kata_images
local = load(Path('deployment/baremetal/local-block-storage.example.yaml'))
storage = resource(local, 'StorageClass', 'openshell-local')
pv = resource(local, 'PersistentVolume', 'openshell-workspace-1')['spec']
assert pv['storageClassName'] == storage['metadata']['name']
assert storage['volumeBindingMode'] == 'Immediate'
assert pv['volumeMode'] == 'Block'
assert images(load(tmp / 'cert-manager.yaml')) == {value for key, value in locked.items() if key.startswith('cert_manager_')}
assert images(load(tmp / 'agent-sandbox.yaml')) == {locked['agent_sandbox_controller']}
print('PeerPods, CSI, cert-manager, Kata and agent-sandbox render checks passed')
PY
