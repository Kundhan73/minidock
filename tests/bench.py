#!/usr/bin/env python3
"""Benchmarks for minidock (root, Linux). Prints Markdown tables; ~1 minute."""
import os, statistics, subprocess, time

MD = os.environ.get("MD", "/src/build/minidock")
N = 100
QUIET = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def md(*args, **kw):
    return subprocess.run([MD, *map(str, args)], **{**QUIET, **kw})


def latency(label, argv, untimed=None):
    ms = []
    for i in range(N + 1):
        t = time.perf_counter()
        subprocess.run(argv, check=True, **QUIET)
        if i:  # the first run only warms the page cache
            ms.append((time.perf_counter() - t) * 1e3)
        if untimed:
            subprocess.run(untimed, check=True, **QUIET)
    ms.sort()
    print(f"| {label} | {statistics.median(ms):.1f} | {ms[int(N * .95)]:.1f} |", flush=True)


print(f"### Latency ({N} runs each)\n\n| Operation | p50 (ms) | p95 (ms) |\n|---|---|---|")
latency("plain fork + exec of `true` (baseline)", ["/bin/true"])
for net, flag in (("loopback only", ["-N"]), ("bridge network", [])):
    latency(f"start: `run -d` until the command is running, {net}",
            [MD, "run", "-d", *flag, "-n", "s", "alpine", "sleep", "1000"], [MD, "rm", "-f", "s"])
    latency(f"full cycle: `run alpine true` and clean up, {net}",
            [MD, "run", "-r", *flag, "alpine", "true"])
md("run", "-d", "-n", "b", "alpine", "sleep", "1000")
latency("`exec` in a running container", [MD, "exec", "b", "true"])
md("rm", "-f", "b")

t = time.perf_counter()
ps = [subprocess.Popen([MD, "run", "-d", "-n", f"p{i}", "alpine", "sleep", "1000"], **QUIET)
      for i in range(50)]
ok = sum(p.wait() == 0 for p in ps)
print(f"\n{ok}/50 containers started in parallel in {(time.perf_counter() - t) * 1e3:.0f} ms")
md("rm", "-f", *[f"p{i}" for i in range(50)])

print("\n### CPU limit accuracy (4 busy loops, 4 s)\n\n| `-c` | measured CPUs | error |\n|---|---|---|")
for limit in (0.25, 0.5, 1, 2):
    cid = subprocess.run([MD, "run", "-d", "-n", "cpu", "-c", str(limit), "alpine", "sh", "-c",
                          "for i in 1 2 3 4; do while :; do :; done & done; wait"],
                         capture_output=True, text=True).stdout.strip()
    stat = f"/sys/fs/cgroup/minidock/{cid}/cpu.stat"
    usage = lambda: int(open(stat).readline().split()[1])  # usage_usec
    time.sleep(0.5)
    u, t = usage(), time.perf_counter()
    time.sleep(4)
    got = (usage() - u) / 1e6 / (time.perf_counter() - t)
    print(f"| {limit} | {got:.3f} | {(got / limit - 1) * 100:+.1f}% |", flush=True)
    md("rm", "-f", "cpu")

print("\n### Memory limit: largest buffer a container can fill\n\n| `-m` | largest OK | OOM-killed at |\n|---|---|---|")
for mb in (32, 64, 128):
    lo, hi = 1, 2 * mb
    while hi - lo > 1:
        mid = (lo + hi) // 2
        good = md("run", "-r", "-N", "-m", f"{mb}M", "alpine", "dd", "if=/dev/zero",
                  "of=/dev/null", f"bs={mid}M", "count=1").returncode == 0
        lo, hi = (mid, hi) if good else (lo, mid)
    print(f"| {mb}M | {lo} MiB | {hi} MiB |", flush=True)
