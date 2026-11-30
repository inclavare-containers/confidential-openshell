"""Guest workspace initialization, device handoff and mount contracts."""
import base64
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
GUEST_LIBEXEC = ROOT / 'deployment/guest/files/usr/libexec/peerpod'
sys.path.insert(0, str(GUEST_LIBEXEC))
import workspace_block
import workspace_volume as workspace


def load_script(name):
    loader = importlib.machinery.SourceFileLoader(name, str(GUEST_LIBEXEC / name))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


native = load_script('open-kata-workspace')
peer = load_script('open-peer-workspace')


class WorkspaceContract(unittest.TestCase):
    def test_initialization_requires_measured_disk_and_key(self):
        policy = {'disk_ids': ['d-test1'], 'key_uri': 'kbs:///default/workspace/key-1'}
        with (mock.patch.object(peer, 'load_policy', return_value=policy),
              mock.patch.object(sys, 'argv', ['open-peer-workspace', 'prepare', 'd-replaced']),
              mock.patch.object(peer, 'find_device') as find):
            with self.assertRaisesRegex(ValueError, 'not bound by measured policy'):
                peer.main()
            find.assert_not_called()
        with mock.patch.object(workspace, 'run', return_value=mock.Mock(stdout=base64.b64encode(b'a'*31))) as command:
            with self.assertRaisesRegex(ValueError, 'exactly 32 key bytes'):
                workspace.get_key(policy['key_uri'])
            command.assert_called_once_with(workspace.CDH_TOOL, 'get-resource', '--resource-uri', policy['key_uri'])

    def test_blank_scan_checks_entire_device_not_only_signatures_or_edges(self):
        size = 64 * 1024 * 1024
        with tempfile.TemporaryFile() as file:
            file.truncate(size)
            workspace.require_zero_device(file.fileno(), size)
            # An arbitrary raw byte in the middle has no filesystem signature.
            for offset in (0, size//2+1, size-1):
                with self.subTest(offset=offset):
                    os.pwrite(file.fileno(), b'x', offset)
                    with self.assertRaisesRegex(ValueError, 'entirely zero-filled'):
                        workspace.require_zero_device(file.fileno(), size)
                    os.pwrite(file.fileno(), b'\0', offset)

    def test_partition_and_holder_are_never_initializable(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp)/'vdb'
            (disk/'holders').mkdir(parents=True)
            workspace.require_unused_disk(disk)
            (disk/'partition').touch()
            with self.assertRaises(ValueError):
                workspace.require_unused_disk(disk)
            (disk/'partition').unlink()
            (disk/'holders/dm-1').touch()
            with self.assertRaises(ValueError):
                workspace.require_unused_disk(disk)

    def test_peer_finds_both_virtio_and_nvme_serials(self):
        with tempfile.TemporaryDirectory() as tmp:
            sys_block = Path(tmp)
            (sys_block/'vdb/device').mkdir(parents=True)
            (sys_block/'vdb/device/serial').write_text('virtio\n')
            (sys_block/'nvme0n2').mkdir()
            (sys_block/'nvme0n2/serial').write_text('d-nvme\n')
            with (mock.patch.object(peer, 'SYS_BLOCK', sys_block),
                  mock.patch.object(Path, 'is_block_device', return_value=True)):
                self.assertEqual(peer.find_device('d-virtio'), Path('/dev/vdb'))
                self.assertEqual(peer.find_device('d-nvme'), Path('/dev/nvme0n2'))
                (sys_block/'nvme0n2/serial').write_text('d-virtio')
                with self.assertRaisesRegex(ValueError, 'ambiguous'):
                    peer.find_device('d-virtio')

    def test_native_blank_disk_with_initialization_disabled_fails_before_key_request(self):
        with (mock.patch.object(workspace, 'require_whole_disk'),
              mock.patch.object(workspace, 'run', return_value=mock.Mock(returncode=1)) as command):
            with (self.assertRaisesRegex(ValueError, 'initialization is disabled'),
                  workspace.prepare_volume(Path('/dev/sdb'), {'allow_initialize': False},
                                           'test', Path('/run/peerpod/test'), Path('/target'))):
                pass
            command.assert_called_once_with('cryptsetup', 'isLuks', Path('/dev/sdb'), allowed=(0, 1))

    def test_first_open_and_reopen_use_cdh(self):
        device = Path('/dev/vdb')
        for initializing, allowed in ((True, True), (False, True), (False, False)):
            with (self.subTest(initializing=initializing, allowed=allowed),
                  tempfile.TemporaryDirectory() as tmp,
                  mock.patch.object(workspace, 'require_whole_disk'),
                  mock.patch.object(workspace, 'require_blank_disk') as blank,
                  mock.patch.object(workspace, 'get_key', return_value=bytearray(b'a'*32)),
                  mock.patch.object(workspace, 'verify_mapper') as verify,
                  mock.patch.object(workspace, 'run') as command):
                root = Path(tmp)
                mapper = 'caa-d-test'
                mapping = root / mapper
                link = root / 'link'
                target = root / 'target'
                pending = {'type': workspace.INIT_PENDING_TOKEN, 'keyslots': []}

                def run(*args, **kwargs):
                    if args[1] == 'isLuks':
                        return mock.Mock(returncode=int(initializing))
                    if args[1] == 'secure-mount':
                        storage = json.loads(Path(args[3]).read_text())
                        self.assertEqual(storage['mount_point'], str(link))
                        self.assertEqual(storage['options'], {
                            'devicePath': str(device), 'sourceType': 'encrypted', 'targetType': 'device',
                            'encryptionType': 'luks2', 'key': 'key', 'mapperName': mapper,
                        })
                        mapping.touch()
                        link.symlink_to(mapping)
                    if args[:3] == ('cryptsetup', 'token', 'import'):
                        self.assertEqual(json.loads(kwargs['stdin']), pending)
                    if args[1] == 'luksDump':
                        tokens = {'4': pending} if initializing else {'4': {'type': 'unrelated'}}
                        return mock.Mock(returncode=0, stdout=json.dumps({'tokens': tokens}).encode())
                    if args[:4] == ('blkid', '-p', '-s', 'TYPE'):
                        return mock.Mock(returncode=2)
                    return mock.Mock(returncode=0)

                command.side_effect = run
                policy = {'allow_initialize': allowed, 'key_uri': 'key'}
                with (mock.patch.multiple(workspace, RUNTIME=root, MAPPERS=root),
                      workspace.prepare_volume(device, policy, mapper, link, target, disk_id='d-test') as acquired):
                    self.assertEqual(acquired, {'directory', 'link', 'mapper', 'mount'})
                commands = [call.args for call in command.call_args_list]
                operations = [args[1] if args[0] in ('cryptsetup', workspace.CDH_TOOL) else args[0]
                              for args in commands]
                if initializing:
                    self.assertEqual(operations, [
                        'isLuks', '--batch-mode', 'token', 'secure-mount', 'luksDump',
                        'blkid', 'token', 'mkfs.ext4', 'mount',
                    ])
                    self.assertIn('luksFormat', command.call_args_list[1].args)
                    self.assertEqual(commands[2], ('cryptsetup', 'token', 'import', device, '--json-file', '-'))
                    self.assertEqual(commands[-3], ('cryptsetup', 'token', 'remove', device, '--token-id', '4'))
                    blank.assert_called_once_with(device, 'd-test')
                else:
                    expected = ['isLuks', 'secure-mount']
                    if allowed:
                        expected.append('luksDump')
                    self.assertEqual(operations, expected + ['mount'])
                    blank.assert_not_called()
                verify.assert_called_once_with(mapping, device)
                self.assertEqual(command.call_args.args,
                                 ('mount', '-t', 'ext4', '-o', 'nodev,nosuid', mapping, target))

    def test_native_failed_open_leaves_startup_probe_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = Path(tmp)
            (control / 'request').write_text('8:0')
            (control / 'workspace.toml').write_text('allow_initialize = false')
            with (mock.patch.object(native, 'CONTROL', control),
                  mock.patch.object(native, 'RUNTIME', control),
                  mock.patch.object(native, 'load_policy', return_value={'allow_initialize': False}),
                  mock.patch.object(native, 'run') as check_initdata,
                  mock.patch.object(Path, 'resolve', autospec=True, return_value=Path('/sys/class/block/sda')) as resolve,
                  mock.patch.object(native, 'prepare_volume', side_effect=ValueError('open failed')) as prepare):
                with self.assertRaisesRegex(ValueError, 'open failed'):
                    native.handoff()
                check_initdata.assert_called_once_with('/usr/local/libexec/openshell-guest/check-initdata', '--kata')
                resolve.assert_called_once_with(Path('/sys/dev/block/8:0'), strict=True)
                prepare.assert_called_once_with(Path('/dev/sda'), {'allow_initialize': False},
                                                'openshell-workspace', control/'workspace-mapper', native.DATA)
                self.assertFalse((control / 'ready').exists())

    def test_native_mapping_checks_active_parameters_and_backing_disk(self):
        status = ('  type: LUKS2\n  cipher: aes-xts-plain64\n'
                  '  keysize: 512 [bits]\n  sector size: 4096 [bytes]\n')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'dm-0/slaves').mkdir(parents=True)
            (root / 'sdb/slaves').mkdir(parents=True)
            (root / 'dm-0/slaves/sdb').symlink_to(root / 'sdb')
            mapper = root / 'dm-0'
            with (mock.patch.object(workspace_block.subprocess, 'check_output', return_value=status) as inspect,
                  mock.patch.object(workspace_block, 'SYS_BLOCK', root)):
                workspace_block.verify_mapper(mapper, Path('/dev/sdb'))
                with self.assertRaisesRegex(ValueError, 'backed by'):
                    workspace_block.verify_mapper(mapper, Path('/dev/sdc'))
                inspect.return_value = status.replace('4096', '512')
                with self.assertRaisesRegex(ValueError, '4096-byte sectors'):
                    workspace_block.verify_mapper(mapper, Path('/dev/sdb'))


if __name__ == '__main__':
    unittest.main()
