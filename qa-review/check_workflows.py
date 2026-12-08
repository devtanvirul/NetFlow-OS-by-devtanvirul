"""Reject forbidden workflow bypasses in PR #17's two workflow files."""
from pathlib import Path
import re
root=Path(__file__).resolve().parents[1]
paths=['.github/workflows/qa-stock-control.yml','qa-review/private-candidate.yml.example']
patterns=(
    r'\bpull_request_target\b',
    r'\bcontinue-on-error\b',
    r'\|\|\s*true\b',
    r'\|\|\s*:(?=\s|;|$)',
    r'\|\|\s*exit\s+0\b',
    r'\bset\s+\+e\b',
)
def forbidden(text):
    return any(re.search(pattern,text) for pattern in patterns)
# Explicit negative/positive fixtures; do not mistake a GitHub expression
# comparing outcomes for a shell failure-suppression operator.
for bad in ('pull_request_target:', 'continue-on-error: true',
            'run: check || true', 'run: check || :', 'run: check||:;',
            'run: check || exit 0', 'run: check||exit  0;',
            'run: set +e', 'run: set   +e; check'):
    if not forbidden(bad):
        raise SystemExit('FAIL bypass scanner negative fixture')
if forbidden("if: always() && (steps.a.outcome == 'success' || steps.a.outcome == 'failure')"):
    raise SystemExit('FAIL bypass scanner positive fixture')
print('PASS bypass scanner fixtures')
for path in paths:
    text=(root/path).read_text()
    if forbidden(text):
        raise SystemExit('FAIL forbidden workflow construct in '+path)
    for line in text.splitlines():
        if re.match(r'\s*(?:-\s*)?uses:',line) and not re.fullmatch(r'\s*(?:-\s*)?uses:\s+\S+@[0-9a-f]{40}\s*',line):
            raise SystemExit('FAIL action not pinned in '+path)
    print('PASS workflow bypass/action pin check: '+path)
