"""Test the same offline web-root assembler used by the SDK package."""
import pathlib
import subprocess
import tempfile
import unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]

class WebRoots(unittest.TestCase):
    def test_explicit_roots_and_module_mime_suffix(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t)
            for name in ('admin-api','portal-api'):
                (p/name).write_text(name)
            dest=p/'www'
            cmd=['sh',ROOT/'packaging/openwrt/web-roots.sh',ROOT/'ui',p,dest]
            subprocess.run(cmd,check=True)
            for site,source in [('admin','accounting'),('portal','portal')]:
                root=dest/site
                files={str(f.relative_to(root)) for f in root.rglob('*') if f.is_file()}
                expected={'index.html','style.css','app.js','cgi-bin/netflow-'+site}
                if site=='admin':expected.update({'setup.html','setup.js'})
                self.assertEqual(files,expected)
                self.assertIn('type="module" src="app.js"',(root/'index.html').read_text())
                self.assertEqual((root/'app.js').read_bytes(),(ROOT/'ui'/source/'app.mjs').read_bytes())
                cgi=root/'cgi-bin'/('netflow-'+site)
                self.assertEqual(cgi.read_text(),site+'-api')
                self.assertEqual(cgi.stat().st_mode&0o777,0o755)
            self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0)
