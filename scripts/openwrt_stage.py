"""Stage only reviewed NetFlow candidate files, and verify release metadata.
Host build tooling only. Never call on a router.
"""
import argparse
import json
import pathlib
import re
import shutil

RELEASE = "25.12.6"
TARGET = "mediatek/filogic"
ARCH = "aarch64_cortex-a53"
PROFILE = "cudy_wr3000s-v1"
SDK = f"openwrt-sdk-{RELEASE}-mediatek-filogic_gcc-14.3.0_musl.Linux-x86_64.tar.zst"
IMAGE = f"openwrt-{RELEASE}-mediatek-filogic-{PROFILE}-squashfs-sysupgrade.bin"
MODULES = "admin_api auth billing bootstrap db_init config_journal setup_watchdog tx_watchdog enforce ledger nds_adapter neighbor netconfig network personal_inventory portal_api provision refresh runtime service_loop supervisor usage usage_buffer native_network_evidence uplink_observation snapshot_profile runtime_uplink nds_peer".split()
# Only explicitly selected read-only observers; no coordinator, executor or fixtures.
EVIDENCE_MODULES = "native_readback_review nft_guard_review fw4_policy_review service_inventory_review web_service_review web_listener_observe dhcp_identity nds_absence_review network_policy_review netifd_wan_review dhcp_dns_observe nds_config_review native_link_sample".split()
EVIDENCE_HEADERS = EVIDENCE_MODULES + ["review_json_keys", "socket_holder_review"]
HEADERS = "auth billing config_journal enforce ledger nds_adapter netconfig network refresh service_loop supervisor usage usage_buffer accounting_settings traffic_cache listener_policy personal_inventory stage_audit stage_security stage_writer receipt_audit uplink_observation tx_firewall_poll pending_evidence snapshot_profile runtime_tx_gate runtime_uplink nds_peer".split()
INTEGRATION = ["netflow-setup-watchdog.init", "netflow-tx-watchdog.init", "netflow-tx-early.init", "netflow-early-guard.init", "netflow-db.init", "netflow-setup.sh", "netflow-wired-check.sh", "netflow-web.init", "netflow-reconcile.init", "netflow-policy-run.sh", "netflow-tx-guard.sh", "fw4/table-pre/90-netflow.nft", "fw4/chain-pre/forward/90-netflow.nft", "fw4/chain-pre/input/90-netflow.nft", "uhttpd-netflow.config", "netflow-preflight.sh", "opennds-netflow.config"]
MIGRATIONS = ["001_initial.sql", "002_ledger.sql", "003_admin.sql", "004_auth.sql", "005_usage.sql", "006_accounting_settings.sql", "007_business_settings.sql", "008_setup_audit_index.sql", "009_setup_generation_index.sql", "010_portal_settings.sql"]


def verify_metadata(profiles, sums):
    if (profiles.get("version_number"), profiles.get("target"), profiles.get("arch_packages")) != (RELEASE, TARGET, ARCH):
        raise ValueError("unexpected release, target or architecture")
    p = profiles["profiles"][PROFILE]
    if "cudy,wr3000s-v1" not in p["supported_devices"]:
        raise ValueError("unexpected device compatibility")
    images = [i for i in p["images"] if i.get("type") == "sysupgrade" and i.get("name") == IMAGE]
    if len(images) != 1:
        raise ValueError("standard sysupgrade image absent or ambiguous")
    hashes = {}
    for line in sums.splitlines():
        fields = line.split()
        if len(fields) != 2 or not re.fullmatch(r"[0-9a-f]{64}", fields[0]):
            continue
        name = fields[1].lstrip("*")
        if name not in (SDK, IMAGE):
            continue
        if name in hashes:
            raise ValueError("duplicate checksum")
        hashes[name] = fields[0]
    if set(hashes) != {SDK, IMAGE} or images[0].get("sha256") != hashes[IMAGE]:
        raise ValueError("checksum metadata mismatch")
    return hashes[SDK], hashes[IMAGE]


ROUTING_REV = '48c808034414a2112cf9d5261a20a320e8d0d170'


def pinned_feeds(config, include_routing=False):
    """Preserve SDK base --root=package (OpenWrt 25.12) and exact revisions."""
    found = {}
    required = {'base', 'packages'} | ({'routing'} if include_routing else set())
    for line in config.splitlines():
        fields = line.split('#', 1)[0].split()
        if not fields:
            continue
        if len(fields) < 3 or fields[-2] not in required:
            continue
        kind, *flags, name, url = fields
        if (kind not in ('src-git', 'src-git-full') or name in found
                or flags not in ([], ['--root=package'])
                or (flags and name != 'base')
                or not re.fullmatch(r'https://[A-Za-z0-9./_-]+(?:\^[0-9a-f]{40}|;v25\.12\.6)', url)
                or (name == 'packages' and '^' not in url)
                or (name == 'routing' and url != 'https://git.openwrt.org/feed/routing.git^' + ROUTING_REV)):
            raise ValueError(f'unsupported or unpinned SDK feed: {name}')
        found[name] = ' '.join(fields)
    if set(found) != required:
        raise ValueError('missing SDK feeds')
    return ''.join(found[name] + '\n' for name in ('base', 'packages', 'routing') if name in required)


def candidate_config(config, include_opennds=False):
    """Disable SDK's build-all defaults; retain target ABI and other settings."""
    keys = {'ALL', 'ALL_NONSHARED', 'ALL_KMODS', 'AUTOREMOVE'}
    out = []
    for line in config.splitlines():
        match = re.match(r'(?:# )?CONFIG_([A-Za-z0-9_+.-]+)(?:=| is not set)', line)
        if match and (match[1] in keys or match[1].startswith('PACKAGE_')):
            continue
        out.append(line)
    out.extend(f'# CONFIG_{key} is not set' for key in sorted(keys))
    out.append('CONFIG_PACKAGE_netflow-core-candidate=m')
    if include_opennds:
        out.append('CONFIG_PACKAGE_opennds=m')
    return '\n'.join(out) + '\n'


def stage(root, dst):
    if dst.exists():
        raise ValueError("destination already exists")
    files = {"packaging/openwrt/Makefile": "Makefile", "packaging/openwrt/native.mk": "native.mk", "packaging/openwrt/web-roots.sh": "web-roots.sh"}
    files.update({f"src/{name}.c": f"src/{name}.c" for name in MODULES})
    files.update({f"src/{name}.h": f"src/{name}.h" for name in HEADERS})
    files.update({f"qa-review/{name}.c": f"src/{name}.c" for name in EVIDENCE_MODULES})
    files.update({f"qa-review/{name}.h": f"src/{name}.h" for name in EVIDENCE_HEADERS})
    files.update({f"db/{name}": f"db/{name}" for name in MIGRATIONS})
    files.update({f"ui/accounting/{name}": f"ui/accounting/{name}" for name in ("index.html", "style.css", "app.mjs", "setup.html", "setup.mjs")})
    files.update({f"ui/portal/{name}": f"ui/portal/{name}" for name in ("index.html", "style.css", "app.mjs")})
    files.update({f"integration/openwrt/{name}": f"integration/{name}" for name in INTEGRATION})
    for name in files:
        src = root / name
        if not src.is_file() or src.is_symlink() or not src.resolve().is_relative_to(root.resolve()):
            raise ValueError(f"unsafe or missing source: {name}")
    for name, target in files.items():
        dest = dst / target
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / name, dest)
    print(f"Staged {len(files)} allowlisted source/data files (inert candidate)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    meta = sub.add_parser("verify")
    meta.add_argument("profiles", type=pathlib.Path)
    meta.add_argument("sums", type=pathlib.Path)
    feeds = sub.add_parser("feeds")
    feeds.add_argument("config", type=pathlib.Path)
    feeds.add_argument("--routing", action="store_true")
    cfg = sub.add_parser("config")
    cfg.add_argument("config", type=pathlib.Path)
    cfg.add_argument("--opennds", action="store_true")
    copy = sub.add_parser("stage")
    copy.add_argument("root", type=pathlib.Path)
    copy.add_argument("destination", type=pathlib.Path)
    args = parser.parse_args()
    if args.command == "verify":
        sdk_hash, image_hash = verify_metadata(json.loads(args.profiles.read_text()), args.sums.read_text())
        print(f"{sdk_hash}  {SDK}")
        print(f"{image_hash}  {IMAGE}")
    elif args.command == "feeds":
        print(pinned_feeds(args.config.read_text(), args.routing), end="")
    elif args.command == "config":
        print(candidate_config(args.config.read_text() if args.config.exists() else "", args.opennds), end="")
    else:
        stage(args.root, args.destination)


if __name__ == "__main__":
    main()
