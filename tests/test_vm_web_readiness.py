"""Exercise the exact guest readiness functions without booting a VM."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

GUEST = Path(__file__).resolve().parent / 'native-openwrt' / 'vm-guest.sh'
SOURCE = GUEST.read_text()
FUNCTIONS = SOURCE[SOURCE.index('web_pids(){\n'):SOURCE.index('\nnft_table_absent(){')]


class WebReadinessTest(unittest.TestCase):
    def run_case(self, body):
        shells = [['sh']]
        if shutil.which('busybox'):
            shells.append(['busybox', 'ash'])
        for shell in shells:
            with self.subTest(shell=shell), tempfile.TemporaryDirectory() as tmp:
                funcs = FUNCTIONS.replace('/tmp/netflow-service.json', tmp + '/service.json')
                script = 'set -eu\n' + funcs + '\n' + body
                subprocess.run(shell + ['-c', script], check=True, cwd=tmp, timeout=5)

    def test_late_pids(self):
        self.run_case('''attempt=0
ubus(){ printf '%s\\n' '"running": true' '"running": true'; }
pidof(){ [ "$attempt" -ge 2 ] || return 1; echo '101 102'; }
sleep(){ attempt=$((attempt+1)); }
wait_web
[ "$attempt" = 2 ] && [ "$web_ready_pids" = '101 102' ]''')

    def test_never_ready(self):
        self.run_case('''attempt=0
ubus(){ printf '%s\\n' '"running": true' '"running": true'; }
pidof(){ echo 101; }
sleep(){ attempt=$((attempt+1)); }
if wait_web; then exit 1; fi
[ "$attempt" = 25 ] && [ -z "$web_ready_pids" ]''')

    def test_ubus_failure(self):
        self.run_case('''attempt=0
ubus(){ printf '%s\\n' '"running": true' '"running": true'; return 1; }
pidof(){ echo '101 102'; }
sleep(){ attempt=$((attempt+1)); }
if wait_web; then exit 1; fi
[ "$attempt" = 25 ] && [ -z "$web_ready_pids" ]''')

    def test_bad_pid_sets(self):
        self.run_case('''pidof(){ printf '%s\\n' "$fixture"; }
for fixture in '' '101' '101 101' '101 0' '101 x' '101 102 103'; do
 if web_pids; then exit 1; fi
done
fixture='102 101'
[ "$(web_pids)" = '102 101' ]''')

    def test_restart_requires_both_replaced(self):
        self.run_case('''if web_replaced '101 102' '102 101'; then exit 1; fi
if web_replaced '101 102' '103 102'; then exit 1; fi
if web_replaced '101 102' '101 103'; then exit 1; fi
web_replaced '101 102' '103 104' ''')


if __name__ == '__main__':
    unittest.main()
