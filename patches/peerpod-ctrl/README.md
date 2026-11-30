# PeerPod controller patches

The controller is part of CAA and is built from the same v0.24.0 base. Its
queue references two Alibaba Cloud deletion fixes from the CAA queue:

- [provider/0001](../cloud-api-adaptor/provider/0001-alibabacloud-confirm-delete-absence.patch)
  keeps a deletion error unless a typed response confirms that the exact
  instance no longer exists, and handles non-SDK errors without panicking.
- [provider/0002](../cloud-api-adaptor/provider/0002-alibabacloud-retry-initializing-delete.patch)
  retries deletion while the instance is still initializing, within a 30-second
  deadline that honors cancellation.

The base commit and result tree are in
[sources.lock.json](../../deployment/build/sources.lock.json).
