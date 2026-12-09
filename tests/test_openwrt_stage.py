"""No network or router required: validate release checks and source allowlist."""
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'scripts'))
import openwrt_stage as s

ROOT = pathlib.Path(__file__).resolve().parents[1]

class BuildMetadata(unittest.TestCase):
    def setUp(self):
        self.a, self.b = 'a'*64, 'b'*64
        self.p = dict(version_number=s.RELEASE,target=s.TARGET,arch_packages=s.ARCH,profiles={s.PROFILE:dict(supported_devices=['cudy,wr3000s-v1'],images=[dict(type='sysupgrade',name=s.IMAGE,sha256=self.b)])})
        self.sums = f'{self.a} *{s.SDK}\n{self.b} *{s.IMAGE}\n'
    def test_matching_metadata(self):
        self.assertEqual(s.verify_metadata(self.p,self.sums),(self.a,self.b))
    def test_wrong_arch(self):
        self.p['arch_packages']='x86_64'
        with self.assertRaises(ValueError): s.verify_metadata(self.p,self.sums)
    def test_wrong_variant(self):
        self.p['profiles'][s.PROFILE]['images'][0]['name']=s.IMAGE.replace('v1-','v1-ubootmod-')
        with self.assertRaises(ValueError): s.verify_metadata(self.p,self.sums)
    def test_mismatch_and_duplicate(self):
        for sums in (self.sums.replace(self.b,'c'*64),self.sums+self.sums):
            with self.assertRaises(ValueError): s.verify_metadata(self.p,sums)
    def test_sdk_root_flag(self):
        base = f'src-git --root=package base https://git.openwrt.org/openwrt/openwrt.git^{self.a[:40]}'
        packages = f'src-git-full packages https://git.openwrt.org/feed/packages.git^{self.b[:40]}'
        self.assertEqual(s.pinned_feeds(base+' # base feed\n'+packages+'\n'),base+'\n'+packages+'\n')
    def test_unpinned_feeds_rejected(self):
        base = 'src-git --root=package base https://git.openwrt.org/openwrt/openwrt.git;v25.12.6'
        packages = 'src-git packages https://git.openwrt.org/feed/packages.git;openwrt-25.12'
        with self.assertRaises(ValueError): s.pinned_feeds(base+'\n'+packages)
    def test_pinned_routing_opt_in(self):
        base = f'src-git --root=package base https://git.openwrt.org/openwrt/openwrt.git^{self.a[:40]}'
        packages = f'src-git packages https://git.openwrt.org/feed/packages.git^{self.b[:40]}'
        routing = 'src-git routing https://git.openwrt.org/feed/routing.git^' + s.ROUTING_REV
        cfg = '\n'.join((base, packages, routing))
        self.assertEqual(s.pinned_feeds(cfg, True), cfg+'\n')
        self.assertEqual(s.pinned_feeds(cfg), base+'\n'+packages+'\n')
        with self.assertRaises(ValueError): s.pinned_feeds(cfg.replace(s.ROUTING_REV,'c'*40),True)
        with self.assertRaises(ValueError): s.pinned_feeds(base+'\n'+packages,True)
        self.assertIn('CONFIG_PACKAGE_opennds=m',s.candidate_config('',True))
    def test_candidate_config(self):
        cfg = 'CONFIG_TARGET_ARCH="aarch64"\nCONFIG_ALL=y\n# CONFIG_ALL_KMODS is not set\nCONFIG_ALL_NONSHARED=y\nCONFIG_AUTOREMOVE=y\nCONFIG_PACKAGE_kmod-fixture=m\nCONFIG_PACKAGE_netflow-core-candidate=y\n'
        out = s.candidate_config(cfg)
        self.assertIn('CONFIG_TARGET_ARCH="aarch64"\n',out)
        for key in ('ALL','ALL_NONSHARED','ALL_KMODS','AUTOREMOVE'):
            self.assertIn(f'# CONFIG_{key} is not set\n',out)
            self.assertNotIn(f'CONFIG_{key}=y',out)
        self.assertNotIn('CONFIG_PACKAGE_kmod-fixture',out)
        self.assertEqual(out.count('CONFIG_PACKAGE_netflow-core-candidate=m'),1)
        self.assertEqual(s.candidate_config(out),out)
    def test_stage_allowlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst=pathlib.Path(tmp)/'package'
            s.stage(ROOT,dst)
            self.assertTrue((dst/'src/runtime.c').is_file())
            self.assertTrue((dst/'src/db_init.c').is_file())
            self.assertTrue((dst/'src/provision.c').is_file())
            self.assertTrue((dst/'integration/netflow-setup.sh').is_file())
            self.assertTrue((dst/'web-roots.sh').is_file())
            self.assertTrue((dst/'integration/netflow-db.init').is_file())
            self.assertTrue((dst/'integration/netflow-web.init').is_file())
            self.assertTrue((dst/'src/tx_watchdog.c').is_file())
            self.assertEqual((dst/'src/receipt_audit.h').read_bytes(), (ROOT/'src/receipt_audit.h').read_bytes())
            self.assertFalse((dst/'qa-review').exists())
            self.assertFalse((dst/'src/topology_reload.h').exists())
            self.assertEqual((dst/'src/uplink_observation.c').read_bytes(), (ROOT/'src/uplink_observation.c').read_bytes())
            for name in s.EVIDENCE_MODULES:
                self.assertEqual((dst/'src'/f'{name}.c').read_bytes(), (ROOT/'qa-review'/f'{name}.c').read_bytes())
            for name in s.EVIDENCE_HEADERS:
                self.assertEqual((dst/'src'/f'{name}.h').read_bytes(), (ROOT/'qa-review'/f'{name}.h').read_bytes())
            self.assertFalse((dst/'src/native_coordinator_review.c').exists())
            self.assertFalse((dst/'src/topology_service_exec.c').exists())
            self.assertFalse((dst/'src/unified_health_review.c').exists())
            self.assertTrue((dst/'integration/netflow-tx-watchdog.init').is_file())
            self.assertTrue((dst/'integration/netflow-tx-early.init').is_file())
            self.assertFalse((dst/'src/labexec.c').exists())
            self.assertFalse((dst/'release-enabled').exists())
            self.assertFalse((dst/'etc').exists())
            self.assertFalse((dst/'www').exists())
            self.assertTrue((dst/'integration/fw4/chain-pre/input/90-netflow.nft').is_file())
            self.assertTrue((dst/'integration/uhttpd-netflow.config').is_file())
            self.assertTrue((dst/'integration/netflow-preflight.sh').is_file())
            self.assertTrue((dst/'ui/accounting/app.mjs').is_file())
            self.assertTrue((dst/'ui/accounting/setup.html').is_file())
            self.assertTrue((dst/'ui/accounting/setup.mjs').is_file())
            self.assertTrue((dst/'ui/portal/app.mjs').is_file())
            self.assertTrue((dst/'integration/opennds-netflow.config').is_file())
            self.assertFalse((dst/'prototype').exists())
            self.assertFalse((dst/'tests').exists())
            with self.assertRaises(ValueError): s.stage(ROOT,dst)

    def test_staged_native_build_and_fresh_schema(self):
        # Exercise the exact SDK allowlist, not the fuller development tree.
        # Compile only on the host; run only db-init with disposable paths.
        with tempfile.TemporaryDirectory(prefix='nf-stage-host-') as tmp:
            work = pathlib.Path(tmp)
            dst = work / 'package'
            s.stage(ROOT, dst)
            for name in ('stage_audit.h', 'stage_security.h', 'stage_writer.h', 'personal_inventory.h', 'personal_inventory.c'):
                self.assertEqual((dst/'src'/name).read_bytes(), (ROOT/'src'/name).read_bytes())
            self.assertFalse((dst/'src/labexec.h').exists())
            migrations = sorted((ROOT/'db').glob('*.sql'))
            self.assertEqual(sorted(p.name for p in (dst/'db').glob('*.sql')),
                             [p.name for p in migrations])
            for source in migrations:
                self.assertEqual((dst/'db'/source.name).read_bytes(), source.read_bytes())
            subprocess.run(['make', '-f', 'native.mk', '-j2',
                            'CFLAGS=-Os -Wall -Wextra -Werror -pedantic'],
                           cwd=dst, check=True, capture_output=True, timeout=120)
            binaries = ('reconcile', 'reconcile-nds', 'admin-api', 'portal-api',
                        'bootstrap', 'db-init', 'provision', 'setup-watchdog', 'tx-watchdog', 'native-network-evidence')
            self.assertEqual({p.name for p in (dst/'out').iterdir()},
                             set(binaries) | {'config_journal.o', 'netconfig.o'})
            # Same staged C source and migrations, but never run the default
            # /etc/netflow initializer or any native runtime binary on the host.
            state = work/'state'
            exe = work/'db-init-fixture'
            subprocess.run(['cc', '-std=c99', '-Os', '-Wall', '-Wextra', '-Werror', '-pedantic',
                            '-DNF_HOST_TEST', f'-DNF_STATE_DIR="{state}"',
                            f'-DNF_SCHEMA_DIR="{dst}/db"', str(dst/'src/db_init.c'),
                            '-lsqlite3', '-o', str(exe)], check=True, capture_output=True, timeout=30)
            subprocess.run([str(exe)], check=True, capture_output=True, timeout=10)
            db = state/'netflow.sqlite'
            self.assertEqual(db.stat().st_mode & 0o777, 0o600)
            with sqlite3.connect(db) as conn:
                self.assertEqual(conn.execute('PRAGMA user_version').fetchone(), (5,))
                self.assertEqual(conn.execute('PRAGMA integrity_check').fetchall(), [('ok',)])
                self.assertEqual(conn.execute('PRAGMA foreign_key_check').fetchall(), [])
                self.assertEqual({name for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")},
                                 {'customers', 'devices', 'payments', 'usage_buckets', 'ledger_events', 'admin_sessions', 'admin_audit', 'admin_credentials', 'usage_checkpoints', 'accounting_settings', 'business_settings', 'portal_settings'})
                self.assertEqual(conn.execute('SELECT singleton,grace_title,grace_message FROM portal_settings').fetchall(), [(1, '', '')])
                self.assertEqual(conn.execute("SELECT count(*) FROM sqlite_master WHERE type='index' AND name IN ('setup_audit_outcome_idx','setup_generation_audit_idx')").fetchone(), (2,))
                self.assertEqual(conn.execute('SELECT count(*) FROM customers').fetchone(), (0,))
                self.assertEqual(conn.execute('SELECT count(*) FROM admin_credentials').fetchone(), (0,))
            before = db.read_bytes()
            subprocess.run([str(exe)], check=True, capture_output=True, timeout=10)
            self.assertEqual(db.read_bytes(), before)

if __name__ == '__main__': unittest.main()
