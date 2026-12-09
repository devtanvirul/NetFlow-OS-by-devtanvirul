"""Offline reconciliation checks; never invoke SDK, ImageBuilder or QEMU."""
import json,pathlib,subprocess
root=pathlib.Path(__file__).resolve().parents[1]
manifest=json.loads((root/'qa-review/BATCH4_SOURCE_MANIFEST.json').read_text())
def tree(ref):
    out=subprocess.check_output(['git','ls-tree','-r','-z',ref],cwd=root)
    result={}
    for row in out.split(b'\0'):
        if not row:continue
        meta,path=row.split(b'\t',1)
        mode,kind,sha=meta.decode().split()
        if kind=='blob':result[path.decode()]=(mode,sha)
    return result
actual=tree('HEAD')
old=tree(manifest['ancestor'])
review=tree(manifest['batch2'])
boot=tree(manifest['batch3'])
selected={}
for item in manifest['selected']:
    p=item['path']
    assert p not in selected
    wanted=(item['mode'],item['blob'])
    assert actual[p]==wanted
    side=review if item['source']=='batch2' else boot
    other=boot if item['source']=='batch2' else review
    assert side[p]==wanted and other.get(p)==old.get(p)
    selected[p]=wanted
assert len(selected)==118
conflicts=set(manifest['archived'])
assert len(conflicts)==7
for p in conflicts:
    assert actual['qa-review/history/batch2/'+p]==review[p]
    assert actual['qa-review/history/batch3/'+p]==boot[p]
for p in set(old)|set(review)|set(boot):
    x,y,z=old.get(p),review.get(p),boot.get(p)
    if x==y==z:
        if p not in {'scripts/openwrt_stage.py','tests/test_openwrt_stage.py'}:
            assert actual.get(p)==x
    elif y==z:
        assert actual.get(p)==y
    elif x==y or x==z:
        assert p in selected
    else:
        assert p in conflicts
print('PASS: exact 118 nonconflicting source blobs and 14 historical document snapshots retained')
