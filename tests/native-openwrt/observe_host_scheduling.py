"""Observe host CPU scheduling during unchanged disposable TCG boot tests."""
import json
import os
import pathlib
import sys
import time

import pexpect
import stock_pc_warm as control

def parse_schedstat(text):
    fields = text.split()
    if len(fields) != 3:
        raise ValueError("invalid schedstat")
    return dict(zip(("runtime_ns", "runqueue_ns", "timeslices"), map(int, fields)))

def sample(pid):
    proc = pathlib.Path("/proc") / str(pid)
    tasks = {}
    for task in (proc / "task").iterdir():
        try:
            tasks[task.name] = {"name": (task / "comm").read_text().strip(),
                                **parse_schedstat((task / "schedstat").read_text())}
        except (FileNotFoundError, ProcessLookupError):
            continue
    if not tasks:
        raise RuntimeError("no QEMU thread samples")
    # Read host cgroup counters only; no scheduler or guest changes.
    cgroup = pathlib.Path("/sys/fs/cgroup")
    entry = pathlib.Path("/proc/self/cgroup").read_text().splitlines()
    unified = next((line[3:] for line in entry if line.startswith("0::")), None)
    if unified is not None:
        cgroup = cgroup / unified.lstrip("/")
    counters = {}
    for name in ("cpu.stat", "cpu.max", "cpu.pressure"):
        try:
            counters[name] = (cgroup / name).read_text().strip()
        except FileNotFoundError:
            pass
    return {"monotonic": time.monotonic(), "tasks": tasks, "cgroup": counters}

def deltas(before, after):
    out = {}
    for tid in before["tasks"].keys() & after["tasks"].keys():
        a, b = before["tasks"][tid], after["tasks"][tid]
        if a["name"] == b["name"]:
            out[tid] = {"name": a["name"], **{k: b[k] - a[k] for k in
                       ("runtime_ns", "runqueue_ns", "timeslices")}}
    return {"wall_seconds": after["monotonic"] - before["monotonic"],
            "thread_deltas": out, "cgroup_before": before["cgroup"],
            "cgroup_after": after["cgroup"]}

def main():
    assert parse_schedstat("10 20 3\n") == {"runtime_ns": 10, "runqueue_ns": 20, "timeslices": 3}
    assert parse_schedstat("0 0 0")["timeslices"] == 0
    fixture = sample(os.getpid())
    assert fixture["tasks"]
    print("PASS: host scheduling observation fixtures", flush=True)
    image = pathlib.Path(sys.argv[1]).resolve()
    import hashlib
    control.URL = image.as_uri()
    control.SHA = hashlib.sha256(image.read_bytes()).hexdigest()
    print("Diagnostic image SHA256:", control.SHA, flush=True)
    original = control.console
    results = []
    for attempt in (1, 2):
        count = 0
        def observed(q, deadline):
            nonlocal count
            count += 1
            before = sample(q.pid)
            try:
                return original(q, deadline)
            finally:
                after = sample(q.pid)
                print("HOST SCHEDULING:", json.dumps({"attempt": attempt, "console": count,
                      **deltas(before, after)}, sort_keys=True), flush=True)
        control.console = observed
        try:
            control.main()
        except pexpect.TIMEOUT:
            results.append("TIMEOUT")
        else:
            results.append("PASS")
        finally:
            control.console = original
        print("HOST DIAGNOSTIC RESULT:", attempt, results[-1], flush=True)
    print("HOST DIAGNOSTIC SUMMARY:", results, flush=True)
    if results != ["PASS", "PASS"]:
        raise RuntimeError("warm reboot repeatability not qualified")

if __name__ == "__main__":
    main()
