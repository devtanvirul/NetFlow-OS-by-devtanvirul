# Sourced only inside the isolated native lab, after watcher readiness.
# Exercise the privileged boundary independently of CGI and ensure a simulated
# abandoned workspace is reclaimed without changing the exact live baseline.
[ -f /.dockerenv ] && [ "$(id -u)" = 0 ] || exit 1
stage=missing-generation-intent
orphan=/owrt/tmp/nf-tx-work/work.Orph01
mkdir -m 700 "$orphan"
mkdir -m 700 "$orphan/delta"
touch "$orphan/network" "$orphan/delta/firewall"
unbound=$(txid)
python3 - "$unbound" <<'PYGEN'
import sqlite3,sys,time
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 d.execute("INSERT INTO admin_audit(actor,action,subject,recorded_at) VALUES('fixture','setup_apply_intent',?,?)",(sys.argv[1],int(time.time())))
PYGEN
if ow "$tx" begin-http "$unbound" "$owner" "$generation"; then exit 1; fi
[ ! -e "$orphan" ]
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
sha256sum -c "$tmp/pre-apply.sums" >/dev/null
guard_open
echo 'PASS: missing durable generation intent denied; abandoned native workspace reclaimed'

stage=generation-intent-write-failure
python3 - "$tmp/audit-before" <<'PYGEN'
import pathlib,sqlite3,sys
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 pathlib.Path(sys.argv[1]).write_text(str(d.execute('SELECT count(*) FROM admin_audit').fetchone()[0]))
 d.execute("CREATE TRIGGER fixture_deny_generation BEFORE INSERT ON admin_audit WHEN NEW.action='setup_generation_intent' BEGIN SELECT RAISE(ABORT,'fixture'); END")
PYGEN
[ "$(m curl -sS --max-time 3 --cacert "$tmp/trust.pem" --config "$tmp/curl.conf" -H 'Content-Type: application/json' -H 'Origin: https://192.168.1.1' --data-binary @"$tmp/apply.json" -o /dev/null -w '%{http_code}' "$apply_url")" = 500 ]
sha256sum -c "$tmp/pre-apply.sums" >/dev/null
guard_open
[ ! -e /owrt/etc/netflow/uci-journal/live.pending ]
python3 - "$tmp/audit-before" <<'PYGEN'
import pathlib,sqlite3,sys
with sqlite3.connect('/owrt/etc/netflow/netflow.sqlite') as d:
 assert d.execute('SELECT count(*) FROM admin_audit').fetchone()[0]==int(pathlib.Path(sys.argv[1]).read_text())
 d.execute('DROP TRIGGER fixture_deny_generation')
PYGEN
echo 'PASS: generation-intent insert failure rolled back canonical intent before any live write'
