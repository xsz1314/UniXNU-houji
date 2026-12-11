#!/usr/bin/env python3
"""Assemble the 64 MiB HOUJIESP FAT32 RAM payload for the houji UEFI image.

Contract (kept identical to the upstream scripts/make-ram-payload.py so that the
unmodified scripts/stage-ram-payload.py and scripts/pack-uefi.py accept it):

  * 64 MiB FAT32 volume, 512-byte sectors, label HOUJIESP
  * /EFI/UniXNU/unixnu.toml      UniXNU boot menu (driver + kernel entries)
  * /Payloads/kernel.macho       XNU Mach-O
  * /Payloads/kernel.macho.adt   Apple device tree handed to the kernel
  * /Drivers/DarwinBoot.efi      DarwinBoot UEFI loader
  * <output>.json                sha256/crc32/files record consumed by the port

Provenance: the upstream generator rejects a kernel without the literal
'HOUJI CPU:' console marker.  The CI-built houji kernel (Kizashi3 device tree,
UniXNU 1c9261) does not print that string, so this generator proves provenance
with a pinned SHA-256 instead: --kernel-sha256 must match the artifact exactly,
the image must be a plain AArch64 Mach-O executable, it must carry HOUJI
strings, and it must not contain the Vermeer reference-kernel markers.

Only writes host files.  Never connects to a device and never calls fastboot.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import zlib

SECTOR = 512
PAYLOAD_BYTES = 64 * 1024 * 1024

CONFIG = '''version = 1
[boot]
default = "xnu"
timeout = 5
fallback_timeout = 120
rotate = 0
[ui]
title = "Xiaomi 14 XNU first entry"
[[driver]]
path = "/Drivers/DarwinBoot.efi"
connect = true
[[entry]]
id = "xnu"
title = "Darwin 22 - one CPU - RAM only"
type = "xnu"
path = "/Payloads/kernel.macho"
args = "{boot_args}"
[[entry]]
id = "restart"
title = "Restart to Android"
type = "action"
action = "reset"
'''


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise SystemExit('payload: ' + message)


def check_kernel(data, expected_sha):
    require(len(data) >= 0x1000, 'kernel.macho is too small')
    magic, cputype, cpusubtype, filetype = struct.unpack_from('<IiiI', data)
    require((magic, cputype, filetype) == (0xfeedfacf, 0x0100000c, 2),
            'kernel.macho is not a plain AArch64 Mach-O executable '
            '(magic 0x%08x cputype 0x%x filetype %d)' % (magic, cputype & 0xffffffff, filetype))
    require(cpusubtype == 0, 'kernel.macho cpusubtype is %d, not a plain arm64 slice' % cpusubtype)
    digest = sha256(data)
    require(digest == expected_sha.lower(),
            'kernel.macho sha256 %s does not match pinned %s' % (digest, expected_sha.lower()))
    require(b'HOUJI' in data, 'kernel.macho carries no HOUJI marker (not a houji port kernel)')
    for foreign in (b'vermeer_ufs_', b'vermeer_usb_'):
        require(foreign not in data, 'kernel.macho contains %r (Vermeer reference kernel)' % foreign)
    require(len(data) <= PAYLOAD_BYTES - 2 * 1024 * 1024, 'kernel.macho does not fit the 64 MiB payload')
    return digest


def check_adt(data):
    require(len(data) >= 64, 'houji.adt is too small')
    nprops, _nchildren = struct.unpack_from('<II', data, 0)
    require(1 <= nprops <= 64, 'houji.adt root node declares %d properties' % nprops)
    offset = 8
    key = data[offset:offset + 32].split(b'\0')[0]
    require(key == b'name', 'houji.adt root has no leading name property')
    vlen = struct.unpack_from('<I', data, offset + 32)[0]
    value = data[offset + 36:offset + 36 + vlen]
    require(value.rstrip(b'\0') == b'device-tree', 'houji.adt root name is not device-tree')
    offset += 36 + vlen + (-vlen % 4)
    key = data[offset:offset + 32].split(b'\0')[0]
    vlen = struct.unpack_from('<I', data, offset + 32)[0]
    model = data[offset + 36:offset + 36 + vlen]
    require(key == b'model', 'houji.adt has no root model property')
    require(b'houji' in model.lower(), 'houji.adt root model %r is not a houji node' % model)
    return sha256(data)


def check_darwinboot(data):
    require(len(data) > 0x100, 'DarwinBoot.efi is too small')
    require(data[:2] == b'MZ', 'DarwinBoot.efi lacks the DOS header')
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    require(pe + 6 <= len(data) and data[pe:pe + 4] == b'PE\0\0', 'DarwinBoot.efi lacks the PE header')
    machine = struct.unpack_from('<H', data, pe + 4)[0]
    require(machine == 0xaa64, 'DarwinBoot.efi machine is 0x%04x, not AArch64' % machine)
    return sha256(data)


def mtools(tool, *args):
    subprocess.run([tool, *map(str, args)], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, required=True,
                        help='directory with kernel.macho, houji.adt and DarwinBoot.efi')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--kernel-sha256', required=True,
                        help='pinned SHA-256 of the CI-built kernel.macho')
    parser.add_argument('--boot-args',
                        default='-v serial=3 debug=0x14e keepsyms=1 cpus=1')
    args = parser.parse_args()

    require(len(args.boot_args.encode()) <= 512 and '\0' not in args.boot_args
            and '\n' not in args.boot_args, 'unexpected boot arguments')
    for tool in ('mformat', 'mmd', 'mcopy'):
        require(shutil.which(tool) is not None, '%s is missing (install mtools)' % tool)

    kernel = (args.inputs / 'kernel.macho').read_bytes()
    kernel_sha = check_kernel(kernel, args.kernel_sha256)
    adt = (args.inputs / 'houji.adt').read_bytes()
    adt_sha = check_adt(adt)
    darwinboot = (args.inputs / 'DarwinBoot.efi').read_bytes()
    darwinboot_sha = check_darwinboot(darwinboot)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('wb') as handle:
        handle.truncate(PAYLOAD_BYTES)
    mtools('mformat', '-F', '-v', 'HOUJIESP', '-N', '0x484f554a', '-i', args.output, '::')
    mtools('mmd', '-i', args.output, '::/EFI', '::/EFI/UniXNU', '::/Payloads', '::/Drivers')

    hashes = {}
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        (temp / 'unixnu.toml').write_text(CONFIG.format(boot_args=args.boot_args))
        files = {
            'EFI/UniXNU/unixnu.toml': temp / 'unixnu.toml',
            'Payloads/kernel.macho': args.inputs / 'kernel.macho',
            'Payloads/kernel.macho.adt': args.inputs / 'houji.adt',
            'Drivers/DarwinBoot.efi': args.inputs / 'DarwinBoot.efi',
        }
        for name, source in files.items():
            mtools('mcopy', '-o', '-i', args.output, source, '::/' + name)
            destination = temp / ('roundtrip-' + Path(name).name)
            mtools('mcopy', '-o', '-i', args.output, '::/' + name, destination)
            require(source.read_bytes() == destination.read_bytes(),
                    'FAT round-trip mismatch for ' + name)
            hashes[name] = sha256(destination.read_bytes())

    data = args.output.read_bytes()
    require(len(data) == PAYLOAD_BYTES, 'payload size is not 64 MiB')
    require(struct.unpack_from('<H', data, 11)[0] == SECTOR, 'payload sector size is not 512')
    require(data[71:82] == b'HOUJIESP   ' and data[82:90] == b'FAT32   ',
            'payload boot sector is not the HOUJIESP FAT32 volume')
    require(struct.unpack_from('<I', data, 32)[0] * SECTOR == len(data), 'payload total sectors mismatch')
    require(data[510:512] == b'\x55\xaa', 'payload boot sector signature missing')

    report = {
        'bytes': len(data),
        'sha256': sha256(data),
        'crc32': '%08x' % zlib.crc32(data),
        'files': hashes,
        'kernel_sha256': kernel_sha,
        'adt_sha256': adt_sha,
        'darwinboot_sha256': darwinboot_sha,
        'boot_args': args.boot_args,
        'volume': 'HOUJIESP',
        'contains_xnu': True,
        'physical_storage': False,
        'physical_storage_drivers': False,
        'test_scope': 'XNU first entry; no system volume, no storage driver',
        'storage_write_policy': 'none',
        'native_storage_policy': 'none',
        'contains_oem_diagnostic_patches': False,
        'hardware_tested': False,
    }
    args.output.with_suffix('.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
