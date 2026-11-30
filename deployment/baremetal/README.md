# Native Kata files

Used by the [native Kata steps](../../docs/deployment.md#3b-native-kata) of the
deployment guide:

| File | Purpose |
| --- | --- |
| [`kata-values.yaml`](kata-values.yaml) | Values for the upstream kata-deploy 4.4.0 chart |
| [`prepare-guest.py`](prepare-guest.py) | Extracts the raw disk and UKI from the release image and writes the Go shim drop-in (`guest.toml`) |
| [`guest-references.py`](guest-references.py) | Derives the native boot references for that drop-in |
| [`local-block-storage.example.yaml`](local-block-storage.example.yaml) | Static local PV and StorageClass for a single worker |

The native platform references are installed with the driver. When the Kata
version changes, follow
[updating the native Kata boot references](../../docs/operations.md#update-the-native-kata-boot-references).

Only the Go `kata-qemu-tdx` shim has been validated. With Kata 4.4 and
virtio-scsi a second block device can fail the guest's SCSI scan, so the
workspace is the only supported workload block device; use Memory emptyDirs.
Use `--memory 16Gi` for the pinned Community image: its layers unpack in guest
memory.
