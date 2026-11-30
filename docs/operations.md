# Operate a deployment

These procedures use the paths from the [deployment guide](deployment.md).
One trusted host serves one deployment: the systemd units, ports and `/etc`
paths are fixed.

## Trusted state

| Path on T | Contents |
| --- | --- |
| `/etc/openshell-confidential/` | `driver.env`, `gateway.toml`, kubeconfig, base initdata, Trustee client settings and admin key |
| `/var/lib/openshell-confidential/tls/` | Gateway CA, server, operator client and JWT keys |
| `/var/lib/openshell-confidential/data/` | Gateway database |
| `/var/lib/openshell-confidential/driver/` | Sandbox owners, attempts, workspace keys and revocation markers |
| `/etc/trustee/`, `/opt/trustee/` | Trustee PKI, configuration, policies, reference values and resources |

Losing the driver state loses the workspace keys. Recreating a PVC on the same
disk does not recover a workspace without them.

## Stop and back up

1. Record each sandbox to keep: its name, Sandbox CR UID, PVC, PV and, on ACK,
   the cloud disk ID (see [live acceptance](live-acceptance.md)).
2. Stop the sandboxes with `openshell sandbox stop NAME`, while the Gateway,
   driver, Trustee and storage are still running. Do not delete sandboxes
   whose workspaces you keep. On ACK, wait until the role VMs are gone and the
   disks are `Available`.
3. Stop the writers and archive the trusted state:

   ```bash
   systemctl stop openshell-confidential-gateway openshell-confidential-driver
   systemctl stop kbs as
   BACKUP=/var/backups/openshell/$(date -u +%Y%m%dT%H%M%SZ)
   install -d -m 0700 $BACKUP
   tar -C / -czf $BACKUP/trusted-state.tgz etc/openshell-confidential \
     var/lib/openshell-confidential etc/trustee opt/trustee
   ```

4. Back up the workspace volumes with your storage provider's snapshot tool.

Keep the backup private. It contains every workspace key.

## Update a release

An update keeps the same OpenShell, Kata, guest-components, Trustee and
cluster versions and the same state formats; it does not migrate upstream
versions, clusters or storage.

1. Build and verify the new release. Keep the current one for rollback.
2. Stop and back up as above.
3. Install the new driver binary and replace
   `/usr/libexec/openshell-confidential` and `/usr/share/openshell-confidential`
   from the new checkout. Keep `driver.env`, `gateway.toml` and every key.
4. For a new guest image:
   - ACK: import it and set its ImageID in the PeerPods values. Upgrade the
     chart with the same command as in the deployment guide. Update the guest
     image before a CAA that adds a new user data encoding.
   - Native Kata: prepare the guest artifacts, copy them to the workers and
     upgrade kata-deploy with the new `guest.toml`.
   - Register the new boot references with `register-references.py`.
5. For new CAA, controller or CSI images, set their digests in the Helm values
   and upgrade the charts.
6. Start the services, start one sandbox and run
   [live acceptance](live-acceptance.md). Check the CR UID, disk, LUKS UUID and
   files. Resume the other sandboxes after it passes.

Existing workspaces reopen without initialization; an update never formats
them.

To roll back, stop everything again, reinstall the previous binaries, helpers,
images and references, and restart. Do not restore an old trusted state
archive for a binary rollback: it can revive revoked authorization or lose
later changes.

### Update the native Kata boot references

When the Kata version changes:

1. Inspect the Go shim configuration in the new kata-deploy image. Its
   packaged verity table belongs to Kata's own guest image.
2. Review the release's `virtcontainers/qemu_amd64.go`, `qemu_arch_base.go`,
   `qemu.go:kernelParameters` and `pkg/katautils/{config,create}.go`. Update
   `KATA_VERSION` and the ordered prefix in
   [guest-references.py](../deployment/baremetal/guest-references.py). Check
   the Helm values, firmware identity and RTMR0 event layout.
3. Regenerate the boot references. RTMR1 extends the UKI Authenticode digest
   and firmware boot actions; RTMR2 extends the verified section seed, both
   UTF-16LE LoadOptions digests and the Linux initrd digest.
4. Cold-boot a guest. Compare the predicted registers, full kernel command line
   and event order with a verified quote and its replayed CCEL. Check the
   read-only SquashFS root, the active verity hash and both role appraisals
   before accepting the release.

## Recovery

- After Kubernetes replaces a workload Pod or a worker restarts, run
  `openshell sandbox stop NAME` and `openshell sandbox start NAME` (only
  `start` if it is already stopped). A static local PV recovers only on the
  same worker.
- If a workspace's first initialization stops after the disk was formatted but
  before its file system exists, give the sandbox a new blank disk. The guest
  never reformats a disk it did not just initialize.
- The stopped backup is a disaster recovery input, not a tested automatic
  restore. Restoring onto a new cluster or trusted host needs the same Gateway,
  driver and Trustee identities, matching workspace snapshots and fresh
  cluster credentials. Keep such an environment isolated until appraisal,
  denial and lifecycle checks pass.

## Retire a deployment

1. Delete every sandbox with `openshell sandbox delete NAME` while all
   services run. Do not remove finalizers or controller state to force
   cleanup. Confirm by exact ID that the role Pods, PVCs and, on ACK, role VMs
   and workspace disks are gone. Dispose of retained local PVs as their data
   owner decides.
2. Stop and disable `openshell-confidential-gateway`,
   `openshell-confidential-driver`, `kbs` and `as`.
3. Uninstall the Helm releases: `caa-csi-block`, `peerpods` and `cert-manager`
   on ACK, or `coco` on native Kata. Delete the Agent Sandbox resources and the
   `openshell` namespace if nothing else uses them.
4. On ACK, delete the RAM roles and policies you created, the imported PodVM
   image, its snapshots and OSS object, and the PodVM vSwitch and security
   group. Delete the cluster only if it was created for this deployment.
5. Keep the private backups for the agreed retention period, then remove the
   trusted state.

Finish with an exact-ID inventory of every compute, disk, image, network and
identity resource: each must be absent or explicitly retained with its owner.
