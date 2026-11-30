# Shared TDX guest

Both backends boot the same guest: CAA's Ubuntu mkosi image with its UKI and
SquashFS dm-verity root, built by CAA's own PodVM recipe at v0.24.0. Released
guest-components v0.23.1 provide AA and CDH; Kata agent 4.4.0 and pause are
unmodified released binaries. [The guest lock](../artifacts.lock.json) pins
their sources and digests.

This directory is the overlay added to that recipe:

| Path | Purpose |
| --- | --- |
| [`files/`](files/) | Systemd units and presets, the initial deny policy, initdata checks and the workspace helper |
| [`mkosi.conf`](mkosi.conf) | Extra packages, installed as `mkosi.conf.d/zz-openshell.conf` |
| [`render-guest-initdata.py`](render-guest-initdata.py) | The deployment's base initdata: KBS endpoint and CA, optional registry CAs and image pull proxy |
| [`verify-image.py`](verify-image.py) | Release verification and boot reference derivation |
| [`squid-image-pull.example.conf`](squid-image-pull.example.conf) | Pull proxy allow list for native Kata |

The [deployment guide](../../docs/deployment.md#guest-image) gives the build
commands: `make podvm-binaries`, then the overlay and the CDH ttRPC client,
then `make image`.

## Boot

Peer Pods start CAA's process-user-data, AA, CDH, Kata agent and APF with
systemd. Native Kata starts `kata-containers.target` and the upstream vsock
agent, which loads the measured role policy and starts AA and CDH from the
initdata disk. Its initial policy denies sandbox creation and policy
replacement. Before the native agent starts, its unit creates the
`stub-resolv.conf` target that Kata bind-mounts the Pod's DNS configuration
onto; `systemd-resolved` stays masked so the workload's DNS relay can bind
`127.0.0.53`.

CDH unpacks images under `/var/lib/confidential-containers/image`. The UKI's
`systemd.volatile=state` keeps `/var` in guest memory, which gives the
Community image room to unpack. process-user-data accepts gzip-compressed user
data from the Alibaba Cloud provider; update the guest before a CAA that sends
it.

## Measurement

`verify-image.py` checks the root verity tree, compares the UKI's PE
Authenticode digest with `pesign`, hashes the UKI sections in order and checks
them against `systemd-measure`. The boot references include
`measurement.uki.sha384`, the derived `measurement.uki.rtmr2.sha384`, the
section seed `measurement.uki.sections.sha384`,
`measurement.uki.section.<name>.<name|data>.sha384` and
`measurement.uki.linux.<load_options|initrd>.sha384`. Only the verified
systemd-stub profile of Ubuntu `systemd-boot-efi` 259.5-0ubuntu3.4, without
extra credential or addon initrds, is accepted; anything else fails closed.

The ECS platform map supplies MRTD and three static RTMR0 event digests. Policy
requires the exact six RTMR0 event types, names and order; dynamic ACPI
contents are untrusted VMM input handled by the trusted TDVF and kernel. All
four quoted RTMRs require full replay. RTMR1 is derived from the UKI's
Authenticode digest and the single-UKI launch sequence. Native Kata uses its own
platform map and boot references derived by
[guest-references.py](../baremetal/guest-references.py). Accept a new image
only after a real quote and CCEL replay match.

## Persistent workspace

The driver puts a measured `workspace.toml` into the workload's initdata: the
KBS key URI, the disk, the target of each container that mounts it, the
trusted group and whether initialization is allowed. Initialization is allowed
only on the sandbox's first creation.

One helper serves both backends. Peer Pods' APF calls it with the measured
disk ID, which it matches against the device serial; on native Kata a
restartable sidecar hands it the device's major:minor. The helper:

1. Initializes only a partition-free, fully zero-filled disk while
   initialization is allowed: it creates an embedded-header LUKS2 volume and
   records a one-time initialization permit in a LUKS2 token.
2. Opens the volume with CDH `SecureMount`, then checks the active mapping
   (LUKS2, AES-XTS, 512-bit key, 4096-byte sectors).
3. Creates ext4 only if the permit is present, removing the permit first. A
   disk without the permit is never formatted.
4. Mounts ext4 with `nodev,nosuid`, owned by the trusted group, once per disk;
   seed and agent share the mount.

In measured mode APF ignores the host's file system type, mount options,
read-only flag and group, and fails before opening if any expected target is
missing. A container's own read-only mount stays read-only. Stop/Start reuses
the same disk, header and key with initialization disallowed.
