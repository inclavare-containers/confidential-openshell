# Maintained patches

Only the ACK Peer Pods backend uses these patches. Native Kata runs the
official Kata 4.4.0 release unmodified.

Each queue applies in `series` order with `git am` onto the base commit in
[sources.lock.json](../deployment/build/sources.lock.json), which also records
the expected result tree. `SHA256SUMS` covers every patch file.
[tests/replay-patches.sh](../tests/replay-patches.sh) replays all three queues
and checks the result trees.

| Component | Base | Queue |
| --- | --- | --- |
| Cloud API Adaptor (CAA) | v0.24.0 | [12 patches](cloud-api-adaptor/series) |
| caa-csi-block-driver | `d353400e` (no release yet) | [12 patches](caa-csi-block-driver/series) |
| PeerPod controller | v0.24.0 | [2 CAA patches](peerpod-ctrl/series), referenced in place |

Patches fall into three directories:

- `generic/`: fixes and features for any provider, prepared for upstream
  review. Patches taken from open upstream pull requests keep their original
  commits; the header names the pull request and commit.
- `provider/`: Alibaba Cloud support.
- `confidential-volume/`: the measured encrypted workspace. This is a
  downstream integration that stays minimal until CoCo's persistent
  confidential volume work replaces it.

## Cloud API Adaptor

| Patch | Purpose | Upstream |
| --- | --- | --- |
| [generic/0001](cloud-api-adaptor/generic/0001-apply-pod-fsgroup.patch) – [0003](cloud-api-adaptor/generic/0003-reject-overflowing-fsgroup.patch) | Apply the Pod `fsGroup` to cloud volumes | Commits of [#3491](https://github.com/confidential-containers/cloud-api-adaptor/pull/3491) |
| [generic/0004](cloud-api-adaptor/generic/0004-select-csi-volumes-by-pod-uid.patch) | Select CSI volumes by Pod UID, so a PodVM never attaches another Pod's disks | Pending; related to [#3299](https://github.com/confidential-containers/cloud-api-adaptor/pull/3299) |
| [generic/0005](cloud-api-adaptor/generic/0005-honor-csi-mount-properties.patch) | Honor CSI file system type, mount flags and read-only access in the guest | Pending |
| [generic/0006](cloud-api-adaptor/generic/0006-fix-proxy-dialer-test-race.patch) | Fix a data race in a proxy test fixture | Pending |
| [provider/0001](cloud-api-adaptor/provider/0001-alibabacloud-confirm-delete-absence.patch) | Confirm instance absence after a deletion error instead of panicking | Pending; see [#3473](https://github.com/confidential-containers/cloud-api-adaptor/pull/3473) for IBM Cloud |
| [provider/0002](cloud-api-adaptor/provider/0002-alibabacloud-retry-initializing-delete.patch) | Retry deletion while an instance is still initializing, within 30 seconds | Pending |
| [provider/0003](cloud-api-adaptor/provider/0003-alibabacloud-compress-userdata.patch) | Gzip user data above 32 KiB and decode it in the guest | Pending |
| [provider/0004](cloud-api-adaptor/provider/0004-alibabacloud-attach-retained-disks.patch) | Attach retained disks to a new instance after the old one releases them | Pending; mirrors IBM Cloud [#3297](https://github.com/confidential-containers/cloud-api-adaptor/pull/3297) |
| [provider/0005](cloud-api-adaptor/provider/0005-alibabacloud-report-volume-devices.patch) | Report each disk's guest device path from its ECS serial | Pending |
| [confidential-volume/0001](cloud-api-adaptor/confidential-volume/0001-prepare-measured-workspace.patch) | Check the measured workspace binding, open the disk with the shared guest helper and bind it into the containers | Downstream |

Update the guest before enabling a CAA that compresses user data
(provider/0003). The old guest cannot decode it.

The project's Peer Pod agent policy accepts CAA's
`io.confidentialcontainers.org.peerpodvolumes.target_path` annotation, so CAA
itself needs no change for it.
([#3439](https://github.com/confidential-containers/cloud-api-adaptor/pull/3439)
proposed dropping the annotation and was closed by its author.)

## CSI driver

| Patch | Purpose | Upstream |
| --- | --- | --- |
| [generic/0001](caa-csi-block-driver/generic/0001-pass-pod-fsgroup.patch) | Pass the Pod `fsGroup` to the PodVM | Commit of [#68](https://github.com/confidential-devhub/caa-csi-block-driver/pull/68) |
| [generic/0002](caa-csi-block-driver/generic/0002-report-recovered-volume-capacity.patch) | Report the real capacity of a recovered volume | Pending; related to [#62](https://github.com/confidential-devhub/caa-csi-block-driver/pull/62) |
| [generic/0003](caa-csi-block-driver/generic/0003-honor-capacity-limit-on-create.patch) | Round new volumes to the provider's granularity within the requested limit | Pending; related to [#64](https://github.com/confidential-devhub/caa-csi-block-driver/pull/64) |
| [generic/0004](caa-csi-block-driver/generic/0004-publish-csi-mount-properties.patch) | Publish file system type, ordered mount flags and read-only intent | Pending |
| [generic/0005](caa-csi-block-driver/generic/0005-publish-mount-info-atomically.patch) | Replace `mountInfo.json` atomically so CAA never reads a partial file | Pending |
| [generic/0006](caa-csi-block-driver/generic/0006-recover-node-publish-device-path.patch) | Recover the device path after a node plugin restart | Pending; related to [#47](https://github.com/confidential-devhub/caa-csi-block-driver/pull/47) |
| [generic/0007](caa-csi-block-driver/generic/0007-reject-incompatible-republish.patch) | Make republish idempotent and reject an incompatible one | Pending |
| [generic/0008](caa-csi-block-driver/generic/0008-check-volume-owner-on-unpublish.patch) | Refuse to unpublish a target that belongs to another volume | Pending |
| [generic/0009](caa-csi-block-driver/generic/0009-return-unpublish-cleanup-errors.patch) | Return cleanup errors so kubelet retries unpublish | Pending |
| [generic/0010](caa-csi-block-driver/generic/0010-restore-provisioner-leader-election.patch) | Restore provisioner leader election | Commit of [#58](https://github.com/confidential-devhub/caa-csi-block-driver/pull/58), later removed upstream |
| [provider/0001](caa-csi-block-driver/provider/0001-alibabacloud-essd-provider.patch) | Alibaba Cloud ESSD provider | Pending |
| [provider/0002](caa-csi-block-driver/provider/0002-alibabacloud-deployment.patch) | Helm values, RRSA and deployment example for Alibaba Cloud | Pending |

The capacity patches cover new and recovered volumes. Cloning keeps the
upstream behavior.

## Upstream status

"Pending" means the patch is prepared for upstream review but not submitted.
Submitting is a separate decision. The measured workspace is not meant for
upstream as is: CDH does not yet authenticate the LUKS2 header before opening a
disk, and upstream reverted a similar CAA design
([16a1d27f](https://github.com/confidential-containers/cloud-api-adaptor/commit/16a1d27f))
in favor of CDH. It will move to
[guest-components #1648](https://github.com/confidential-containers/guest-components/pull/1648)
and the persistent volume design
([#1715](https://github.com/confidential-containers/guest-components/pull/1715))
once those land.

Run the [offline suite](../tests/README.md) after changing a queue. Runtime
acceptance follows the [live acceptance procedure](../docs/live-acceptance.md).
