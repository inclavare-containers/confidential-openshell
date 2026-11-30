#!/usr/bin/env python3
"""Prepare a release guest on the trusted publisher and print its Kata TOML drop-in."""
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path, help='verified raw or QCOW2 disk')
    parser.add_argument('directory', type=Path, help='new output directory for the raw disk and UKI')
    parser.add_argument('--install-dir', type=Path,
                        help='absolute guest directory on every worker (defaults to output directory)')
    args = parser.parse_args()
    directory = args.directory.resolve()
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=directory.parent) as scratch:
        new = Path(scratch) / 'guest'
        new.mkdir()
        disk = new / 'system.raw'
        uki = new / 'system.efi'
        subprocess.run(['qemu-img', 'convert', '-O', 'raw', args.image, disk], check=True)
        table = json.loads(subprocess.check_output(['sfdisk', '--json', disk]))['partitiontable']
        partitions = {entry['type'].lower(): entry for entry in table['partitions']}
        esp = partitions['c12a7328-f81f-11d2-ba4b-00a0c93ec93b']
        offset = esp['start'] * table.get('sectorsize', 512)
        subprocess.run(['mcopy', '-i', f'{disk}@@{offset}', '::/EFI/BOOT/BOOTX64.EFI', uki], check=True)
        embedded = subprocess.check_output(['objcopy', '-O', 'binary', '-j', '.cmdline', uki, '/dev/stdout'])
        cmdline = embedded.rstrip(b'\0').decode()
        # The UKI initrd locates the two verity partitions by the embedded roothash.
        cmdline += (' systemd.mask=systemd-resolved.service'
                    ' root=/dev/mapper/root rootfstype=squashfs')
        new.rename(directory)
    print('[hypervisor.qemu]')
    install_dir = args.install_dir or directory
    print('kernel =', json.dumps(str(install_dir / 'system.efi')))
    print('image =', json.dumps(str(install_dir / 'system.raw')))
    # Clear the packaged Kata image's dm-verity table; the UKI initrd builds its own.
    print('kernel_verity_params = ""')
    print('kernel_params =', json.dumps(cmdline))


if __name__ == '__main__':
    main()
