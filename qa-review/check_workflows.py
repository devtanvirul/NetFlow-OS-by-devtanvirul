"""Reject forbidden workflow bypasses in PR #17's two workflow files."""
from pathlib import Path
import re
root=Path(__file__).resolve().parents[1]
paths=['.github/workflows/qa-stock-control.yml','qa-review/private-candidate.yml.example']
for path in paths:
    text=(root/path).read_text()
    for pattern in (r'\bpull_request_target\b',r'\bcontinue-on-error\b',r'\|\|\s*true\b'):
        if re.search(pattern,text):
            raise SystemExit('FAIL forbidden workflow construct in '+path)
    for line in text.splitlines():
        if re.match(r'\s*(?:-\s*)?uses:',line) and not re.fullmatch(r'\s*(?:-\s*)?uses:\s+\S+@[0-9a-f]{40}\s*',line):
            raise SystemExit('FAIL action not pinned in '+path)
    print('PASS workflow bypass/action pin check: '+path)
