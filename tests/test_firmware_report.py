import hashlib
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'scripts'))
from firmware_report import report, REQUIRED, TARGET


class FirmwareReportTest(unittest.TestCase):
    def test_candidate_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            image = root / 'lab-cudy_wr3000s-v1-squashfs-sysupgrade.bin'
            image.write_bytes(b'fixture only')
            manifest = root / 'manifest'
            manifest.write_text(''.join(f'{p} - {"11.2.0-r1" if p == "opennds" else "1"}\n' for p in sorted(REQUIRED)) + 'libsqlite3-0 - 1\n')
            result = report(image, manifest)
            self.assertEqual(result['sha256'], hashlib.sha256(b'fixture only').hexdigest())
            self.assertEqual(result['missing_packages'], [])
            self.assertTrue(result['pinned_opennds'])
            complete = manifest.read_text()
            manifest.write_text(''.join(line for line in complete.splitlines(keepends=True)
                                        if not line.startswith('kmod-nft-bridge - ')))
            self.assertIn('kmod-nft-bridge', report(image, manifest)['missing_packages'])
            manifest.write_text(complete)
            self.assertTrue(report(image, manifest, core_version='1')['pinned_core'])
            self.assertFalse(report(image, manifest, core_version='wrong')['pinned_core'])
            self.assertIsNone(result['runtime_measurements'])
            self.assertFalse(result['flash_authorized'])
            with image.open('r+b') as stream:
                stream.truncate(TARGET + 1)
            self.assertFalse(report(image, manifest)['within_target'])
            measurements = dict(ram_total_kib=100, ram_available_kib=50, overlay_total_kib=100, overlay_available_kib=80)
            self.assertEqual(report(image, manifest, measurements)['runtime_measurements']['ram_available_kib'], 50)
            measurements['ram_available_kib'] = 101
            with self.assertRaises(ValueError):
                report(image, manifest, measurements)
            manifest.write_text('opennds - 10.3.1-r3\n')
            self.assertFalse(report(image, manifest)['pinned_opennds'])
            self.assertTrue(report(image, manifest)['missing_packages'])
            manifest.write_text('opennds - 11.2.0-r1\nopennds - 10.3.1-r3\n')
            with self.assertRaises(ValueError):
                report(image, manifest)
            wrong = root / 'lab-cudy_wr3000s-v1-ubootmod-squashfs-sysupgrade.bin'
            wrong.write_bytes(b'fixture')
            with self.assertRaises(ValueError):
                report(wrong, manifest)


if __name__ == '__main__':
    unittest.main()
