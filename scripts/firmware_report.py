"""Offline candidate image evidence; never connects to or modifies a router."""
import argparse
import hashlib
import json
from pathlib import Path

TARGET = 15 * 1024 * 1024
PROFILE = 'cudy_wr3000s-v1'
REQUIRED = {'netflow-core-candidate', 'opennds', 'firewall4', 'uhttpd', 'kmod-nft-bridge'}


def report(image, manifest, snapshot=None, core_version=None):
    if image.is_symlink() or not image.is_file() or not image.name.endswith(f'-{PROFILE}-squashfs-sysupgrade.bin'):
        raise ValueError('expected standard profile candidate image')
    packages = {}
    for line in manifest.read_text().splitlines():
        if not line.strip():
            continue
        fields = line.split(' - ', 1)
        if len(fields) != 2 or not all(fields) or fields[0] in packages:
            raise ValueError('invalid or duplicate manifest entry')
        packages[fields[0]] = fields[1]
    missing = REQUIRED - packages.keys()
    if not any(name in packages for name in ('libsqlite3', 'libsqlite3-0')):
        missing.add('libsqlite3 (ABI provider)')
    size = image.stat().st_size
    if not size:
        raise ValueError('empty image')
    with image.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    result = dict(profile=PROFILE, bytes=size, sha256=digest, target_bytes=TARGET,
                  within_target=size <= TARGET, packages=packages,
                  missing_packages=sorted(missing),
                  pinned_core=core_version is None or packages.get('netflow-core-candidate') == core_version,
                  pinned_opennds=packages.get('opennds') == '11.2.0-r1',
                  runtime_measurements=None, flash_authorized=False)
    if snapshot is not None:
        keys = ('ram_total_kib', 'ram_available_kib', 'overlay_total_kib', 'overlay_available_kib')
        if set(snapshot) != set(keys) or any(type(snapshot[k]) is not int or snapshot[k] < 0 for k in keys):
            raise ValueError('invalid lab measurement')
        for total, available in ((keys[0], keys[1]), (keys[2], keys[3])):
            if not snapshot[total] or snapshot[available] > snapshot[total]:
                raise ValueError('invalid lab capacity')
        result['runtime_measurements'] = dict(snapshot, provenance='caller-supplied isolated lab; not hardware verification')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('manifest', type=Path)
    parser.add_argument('--lab-snapshot', type=Path)
    parser.add_argument('--core-version')
    args = parser.parse_args()
    result = report(args.image, args.manifest, json.loads(args.lab_snapshot.read_text()) if args.lab_snapshot else None, args.core_version)
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(bool(result['missing_packages']) or not result['pinned_opennds'] or not result['pinned_core'])


if __name__ == '__main__':
    raise SystemExit(main())
