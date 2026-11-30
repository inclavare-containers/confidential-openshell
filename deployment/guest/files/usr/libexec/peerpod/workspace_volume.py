"""Initialize, open and mount an encrypted workspace disk in the guest."""
import array
import base64
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
from tempfile import NamedTemporaryFile
import tomllib

from workspace_block import require_whole_disk, verify_mapper

RUNTIME = Path('/run/peerpod')
CDH_SOCKET = Path('/run/confidential-containers/cdh.sock')
CDH_TOOL = '/usr/local/bin/ttrpc-cdh-tool'
SYS_BLOCK = Path('/sys/class/block')
MAPPERS = Path('/dev/mapper')
BLKGETSIZE64 = 0x80081272
BLKROGET = 0x125e
INIT_PENDING_TOKEN = 'openshell-workspace-init-pending'
VOLUME_RESOURCES = {'mount', 'mapper', 'link', 'directory'}


class WorkspaceRollbackError(ValueError):
    def __init__(self, error, cleanup, remaining):
        super().__init__(f'{error}; workspace cleanup failed: {cleanup}')
        self.remaining = remaining


def load_policy():
    return tomllib.loads((RUNTIME / 'workspace.toml').read_text())


def run(*args, stdin=None, allowed=(0,)):
    result = subprocess.run(args, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode not in allowed:
        raise ValueError(f'{args[0]} exited {result.returncode}: {result.stderr.decode(errors="replace").strip()}')
    return result


def matches_disk(block, disk_id):
    # Alibaba virtio serials omit the d- prefix; NVMe serials include it.
    for relative in ('device/serial', 'serial', 'device/wwid', 'wwid'):
        try:
            identity = (block / relative).read_text().strip(' \t\r\n\0')
        except FileNotFoundError:
            continue
        if identity in (disk_id, disk_id[2:]):
            return True
    return False


def require_zero_device(fd, size):
    os.lseek(fd, 0, os.SEEK_SET)
    remaining = size
    zeros = bytes(8 * 1024 * 1024)
    while remaining:
        chunk = os.read(fd, min(remaining, len(zeros)))
        if not chunk or chunk != zeros[:len(chunk)]:
            raise ValueError('workspace initialization requires an entirely zero-filled disk')
        remaining -= len(chunk)


def require_unused_disk(block):
    require_whole_disk(block)
    if any((block / 'holders').iterdir()):
        raise ValueError('workspace source must be an unused whole disk')


def require_blank_disk(device, disk_id):
    fd = os.open(device, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_EXCL)
    try:
        if not stat.S_ISBLK(os.fstat(fd).st_mode):
            raise ValueError('workspace source is not a block device')
        block = SYS_BLOCK / device.name
        require_unused_disk(block)
        if disk_id is not None and not matches_disk(block, disk_id):
            raise ValueError('workspace kernel disk identity does not match measured cloud disk')
        ro = array.array('i', [0])
        fcntl.ioctl(fd, BLKROGET, ro, True)
        if ro[0]:
            raise ValueError('workspace initialization requires a writable disk')
        size = array.array('Q', [0])
        fcntl.ioctl(fd, BLKGETSIZE64, size, True)
        run('blkid', '-p', device, allowed=(2,))
        require_zero_device(fd, size[0])
    finally:
        os.close(fd)


def get_key(key_uri):
    encoded = run(CDH_TOOL, 'get-resource', '--resource-uri', key_uri).stdout
    key = bytearray(base64.b64decode(encoded.strip(), validate=True))
    if len(key) != 32:
        key[:] = bytes(len(key))
        raise ValueError('workspace requires exactly 32 key bytes')
    return key


def format_blank_disk(device, key_uri):
    key = get_key(key_uri)
    try:
        # Keep the header on the retained encrypted disk.
        run('cryptsetup', '--batch-mode', 'luksFormat', '--type', 'luks2',
            '--cipher', 'aes-xts-plain64', '--key-size', '512', '--sector-size', '4096',
            '--key-file', '-', device, stdin=key)
    finally:
        key[:] = bytes(len(key))
    token = json.dumps({'type': INIT_PENDING_TOKEN, 'keyslots': []}).encode()
    run('cryptsetup', 'token', 'import', device, '--json-file', '-', stdin=token)


def open_with_cdh(device, mapper, link, key_uri):
    with NamedTemporaryFile(mode='w', dir=RUNTIME) as manifest:
        json.dump({
            'volume_type': 'block-device',
            'mount_point': str(link),
            'flags': [],
            'options': {'devicePath': str(device), 'sourceType': 'encrypted',
                        'targetType': 'device', 'encryptionType': 'luks2',
                        'key': key_uri, 'mapperName': mapper},
        }, manifest)
        manifest.flush()
        run(CDH_TOOL, 'secure-mount', '--storage-path', manifest.name)


def mount_uses_mapper(target, mapping):
    return mapping.exists() and target.stat().st_dev == mapping.stat().st_rdev


def target_filesystem(target):
    if not target.exists():
        return None
    device = target.stat().st_dev
    active_device = f'{os.major(device)}:{os.minor(device)}'
    output = run('findmnt', '-n', '-r', '-o', 'TARGET,FSTYPE,MAJ:MIN', '--target', target).stdout
    for line in output.decode().splitlines():
        mountpoint, filesystem, mount_device = line.split()
        if mountpoint == str(target) and mount_device == active_device:
            return filesystem
    return None


def existing_workspace_mount(target, mapping, native):
    filesystem = target_filesystem(target)
    if filesystem is None:
        return False
    if filesystem == 'ext4' and mount_uses_mapper(target, mapping):
        return True
    # Kata creates the memory-backed emptyDir first; the ext4 mount covers it.
    if native and filesystem == 'tmpfs':
        return False
    raise ValueError(f'workspace target {target} is not mounted from {mapping}')


def initialize_workspace_filesystem(device, mapping, policy, native):
    if not policy['allow_initialize']:
        return
    metadata = run('cryptsetup', 'luksDump', '--dump-json-metadata', device).stdout
    tokens = json.loads(metadata)['tokens']
    token_id = next((index for index, token in tokens.items()
                     if token['type'] == INIT_PENDING_TOKEN), None)
    if token_id is None:
        return

    filesystem = run('blkid', '-p', '-s', 'TYPE', '-o', 'value', mapping, allowed=(0, 2))
    if filesystem.returncode == 0 and filesystem.stdout.strip() != b'ext4':
        return

    # Consume the permit before formatting so a retry cannot repeat mkfs.
    run('cryptsetup', 'token', 'remove', device, '--token-id', token_id)
    if filesystem.returncode == 2:
        options = ['-E', f"root_owner={policy['uid']}:{policy['gid']}"] if native else []
        run('mkfs.ext4', *options, mapping)


@contextmanager
def prepare_volume(device, policy, mapper, link, target, *, disk_id=None):
    acquired = set()
    mapping = MAPPERS / mapper
    native = disk_id is None
    require_whole_disk(SYS_BLOCK / device.name)
    mounted = existing_workspace_mount(target, mapping, native)
    try:
        if not native:
            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                target.mkdir()
                acquired.add('directory')
            except FileExistsError:
                pass

        if not mapping.exists():
            if run('cryptsetup', 'isLuks', device, allowed=(0, 1)).returncode == 1:
                if not policy['allow_initialize']:
                    raise ValueError('workspace disk has no LUKS header and initialization is disabled')
                require_blank_disk(device, disk_id)
                format_blank_disk(device, policy['key_uri'])
            had_link = link.is_symlink()
            try:
                open_with_cdh(device, mapper, link, policy['key_uri'])
            finally:
                # CDH opens the mapper before it creates the symlink.
                if mapping.exists():
                    acquired.add('mapper')
                if not had_link and link.is_symlink():
                    acquired.add('link')
        verify_mapper(mapping, device)
        if not mounted:
            initialize_workspace_filesystem(device, mapping, policy, native)
            run('mount', '-t', 'ext4', '-o', 'nodev,nosuid', mapping, target)
            acquired.add('mount')
        yield acquired
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        try:
            close_volume(mapper, link, target, acquired)
        except (OSError, ValueError) as cleanup:
            raise WorkspaceRollbackError(error, cleanup, acquired) from error
        raise


def close_volume(mapper, link, target, resources):
    mapping = MAPPERS / mapper
    if 'mount' in resources:
        if target_filesystem(target) is not None:
            if not mount_uses_mapper(target, mapping):
                raise ValueError(f'workspace target {target} is not mounted from {mapping}')
            run('umount', target)
        resources.remove('mount')
    if 'mapper' in resources:
        if mapping.exists():
            run('cryptsetup', 'close', mapper)
        resources.remove('mapper')
    if 'link' in resources:
        link.unlink(missing_ok=True)
        resources.remove('link')
    if 'directory' in resources:
        try:
            target.rmdir()
        except FileNotFoundError:
            pass
        resources.remove('directory')
