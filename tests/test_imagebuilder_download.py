"""Isolated transport fault injection; no network, router or SDK execution."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HELPER = Path(__file__).resolve().parents[1] / 'scripts' / 'fetch_imagebuilder.sh'
DATA = b'abcdef'
DIGEST = hashlib.sha256(DATA).hexdigest()
MOCK = r'''#!/bin/sh
set -eu
[ "$1" = --disable ] || exit 99
prev=
output=
resume=0
for arg in "$@"; do
    if [ "$prev" = --output ]; then output=$arg; fi
    if [ "$prev" = --continue-at ] && [ "$arg" = - ]; then resume=1; fi
    case "$arg" in --retry|--insecure) exit 99;; esac
    prev=$arg
done
[ "$resume" = 1 ] && [ -n "$output" ] || exit 99
offset=$(wc -c < "$output")
echo "$offset" >> "$TRACE"
case "$MODE:$offset" in
    progress:0) printf a >> "$output"; exit 28;;
    progress:1) printf b >> "$output"; exit 28;;
    progress:2) printf c >> "$output"; exit 28;;
    progress:3) printf d >> "$output"; exit 28;;
    progress:4) printf e >> "$output"; exit 28;;
    progress:5) printf f >> "$output"; exit 0;;
    resume:0) printf abc >> "$output"; exit 28;;
    resume:3) printf def >> "$output"; exit 0;;
    complete-error:0) printf abcdef >> "$output"; exit 92;;
    corrupt:0) printf abcxyz >> "$output"; exit 0;;
    denied:0) printf abc >> "$output"; exit 28;;
    denied:3) exit 33;;
    no-progress:0) exit 28;;
    oversized:0) printf abcdefg >> "$output"; exit 0;;
    short:0) printf abc >> "$output"; exit 0;;
    *) exit 99;;
esac
'''


class DownloadTest(unittest.TestCase):
    def run_fixture(self, mode, existing=None, partial=None, bound=6, policy='exact'):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / 'archive'
            part = root / 'archive.part'
            trace = root / 'trace'
            curl = root / 'curl'
            curl.write_text(MOCK)
            curl.chmod(0o700)
            if existing is not None:
                archive.write_bytes(existing)
            if partial is not None:
                part.write_bytes(partial)
            env = dict(os.environ, PATH=str(root) + ':' + os.environ['PATH'],
                       MODE=mode, TRACE=str(trace))
            result = subprocess.run(
                ['sh', '-ec', '. "$1"; fetch_pinned_archive "$2" "$3" "$5" "$4" "$6"',
                 'fixture', str(HELPER), 'https://invalid.example/archive', str(archive), DIGEST, str(bound), policy],
                env=env, capture_output=True, timeout=5)
            return (result.returncode, archive.read_bytes() if archive.exists() else None,
                    part.read_bytes() if part.exists() else None,
                    trace.read_text().splitlines() if trace.exists() else [])

    def test_resume_after_timeout(self):
        self.assertEqual(self.run_fixture('resume'), (0, DATA, None, ['0', '3']))

    def test_progress_beyond_original_retry_budget(self):
        for bound, policy in [(6, 'exact'), (10, 'bounded')]:
            self.assertEqual(self.run_fixture('progress', bound=bound, policy=policy),
                             (0, DATA, None, ['0','1','2','3','4','5']))

    def test_sdk_bounded_resume(self):
        self.assertEqual(self.run_fixture('resume', bound=10, policy='bounded'),
                         (0, DATA, None, ['0', '3']))
        self.assertEqual(self.run_fixture('complete-error', bound=10, policy='bounded'),
                         (0, DATA, None, ['0']))

    def test_sdk_bounded_rejects_invalid(self):
        for mode, bound in [('corrupt', 10), ('short', 10), ('oversized', 6)]:
            with self.subTest(mode=mode):
                rc, final, _, _ = self.run_fixture(mode, bound=bound, policy='bounded')
                self.assertNotEqual(rc, 0)
                self.assertIsNone(final)

    def test_checksum_failure(self):
        rc, final, part, trace = self.run_fixture('corrupt')
        self.assertNotEqual(rc, 0)
        self.assertIsNone(final)
        self.assertEqual(part, b'abcxyz')
        self.assertEqual(trace, ['0'])

    def test_range_refusal(self):
        rc, final, part, trace = self.run_fixture('denied')
        self.assertNotEqual(rc, 0)
        self.assertIsNone(final)
        self.assertEqual(part, b'abc')
        self.assertEqual(trace, ['0', '3'])

    def test_bounded_attempts(self):
        rc, final, part, trace = self.run_fixture('no-progress')
        self.assertNotEqual(rc, 0)
        self.assertIsNone(final)
        self.assertEqual(trace, ['0'] * 5)

    def test_invalid_size(self):
        for mode in ('oversized', 'short'):
            with self.subTest(mode=mode):
                rc, final, _, trace = self.run_fixture(mode)
                self.assertNotEqual(rc, 0)
                self.assertIsNone(final)
                self.assertEqual(trace, ['0'])

    def test_verified_archive_reused(self):
        self.assertEqual(self.run_fixture('unused', existing=DATA), (0, DATA, None, []))
        rc, _, _, trace = self.run_fixture('unused', existing=b'abcxyz')
        self.assertNotEqual(rc, 0)
        self.assertEqual(trace, [])

    def test_cached_corrupt_archive_is_replaced(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cache = root / 'cache'
            (cache / 'archives').mkdir(parents=True)
            (cache / 'archives/archive').write_bytes(b'abcxyz')
            curl = root / 'curl'
            curl.write_text(MOCK)
            curl.chmod(0o700)
            trace = root / 'trace'
            env = dict(os.environ, PATH=str(root) + ':' + os.environ['PATH'],
                       NF_DL_CACHE=str(cache), MODE='resume', TRACE=str(trace))
            args = ['sh', '-ec', '. "$1"; fetch_cached_archive "$2" "$3" 6 "$4"',
                    'fixture', str(HELPER), 'https://invalid.example/archive',
                    str(root / 'archive'), DIGEST]
            subprocess.run(args, env=env, check=True, capture_output=True, timeout=5)
            self.assertEqual((root / 'archive').read_bytes(), DATA)
            self.assertEqual((cache / 'archives/archive').read_bytes(), DATA)
            self.assertEqual(trace.read_text().splitlines(), ['0', '3'])
            (root / 'archive').unlink()
            subprocess.run(args, env=dict(env, MODE='unused'), check=True,
                           capture_output=True, timeout=5)
            self.assertEqual((root / 'archive').read_bytes(), DATA)
            self.assertEqual(trace.read_text().splitlines(), ['0', '3'])

    def test_cached_bad_complete_partial_is_replaced(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cache = root / 'cache'
            (cache / 'archives').mkdir(parents=True)
            (cache / 'archives/archive.part').write_bytes(b'abcxyz')
            curl = root / 'curl'
            curl.write_text(MOCK)
            curl.chmod(0o700)
            trace = root / 'trace'
            env = dict(os.environ, PATH=str(root) + ':' + os.environ['PATH'],
                       NF_DL_CACHE=str(cache), MODE='resume', TRACE=str(trace))
            args = ['sh', '-ec', '. "$1"; fetch_cached_archive "$2" "$3" 6 "$4"',
                    'fixture', str(HELPER), 'https://invalid.example/archive',
                    str(root / 'archive'), DIGEST]
            subprocess.run(args, env=env, check=True, capture_output=True, timeout=5)
            self.assertEqual((root / 'archive').read_bytes(), DATA)
            self.assertEqual(trace.read_text().splitlines(), ['0', '3'])

    def test_complete_partial_verified(self):
        self.assertEqual(self.run_fixture('unused', partial=DATA), (0, DATA, None, []))
        rc, final, _, trace = self.run_fixture('unused', partial=b'abcxyz')
        self.assertNotEqual(rc, 0)
        self.assertIsNone(final)
        self.assertEqual(trace, [])


if __name__ == '__main__':
    unittest.main()
