# minidock

A small container runtime written from scratch in C: `run`, `ps`, `stop`, `exec`, `logs` and `rm`,
built directly on Linux namespaces, `pivot_root`, overlayfs, cgroups v2 and rtnetlink.
About 1,800 lines, no libraries beyond glibc, no daemon.

![Terminal recording: starting a container with limits, listing it, running ps inside it, talking to it from a second container, opening an interactive shell, and hitting the memory limit](docs/demo.gif)

*A real session, recorded with [`docs/demo.tape`](docs/demo.tape): start a container with memory and CPU limits, look
inside it, reach it from another container, open a shell, then get OOM-killed for exceeding 32 MB.*

## Results

Measured with `make docker-bench` on an Apple M3, inside Docker Desktop's Linux VM
(kernel 7.0, arm64), with container storage on tmpfs.

**Latency** (100 runs each)

| Operation | p50 (ms) | p95 (ms) |
|---|---|---|
| plain fork + exec of `true` (baseline) | 0.1 | 0.2 |
| start: `run -d` until the command is running, loopback only | 1.9 | 2.2 |
| start: `run -d` until the command is running, bridge network | 4.9 | 5.4 |
| full cycle: `run alpine true` and clean up, loopback only | 1.4 | 2.8 |
| full cycle: `run alpine true` and clean up, bridge network | 28.0 | 32.0 |
| `exec` in a running container | 0.6 | 1.0 |

A networked container is running in 5 ms. The full cycle takes 28 ms, so most of the time is spent on
the way out, after the command exits. 50 containers started in parallel were all up in 77 ms.

**CPU limit** (4 busy loops for 4 s)

| `-c` | measured CPUs | error |
|---|---|---|
| 0.25 | 0.250 | -0.2% |
| 0.5 | 0.499 | -0.2% |
| 1 | 1.004 | +0.4% |
| 2 | 1.998 | -0.1% |

**Memory limit** (largest buffer a container can fill)

| `-m` | largest OK | OOM-killed at |
|---|---|---|
| 32M | 31 MiB | 32 MiB |
| 64M | 63 MiB | 64 MiB |
| 128M | 127 MiB | 128 MiB |

**Tests:** 61 end-to-end checks covering isolation, privileges, limits, networking, `exec`, lifecycle,
20 concurrent starts, and leaked resources (cgroups, veths, mounts, processes). They also pass with the
runtime built under AddressSanitizer and UndefinedBehaviorSanitizer (leak detection off).

## Try it

On any machine with Docker, including macOS. Docker is only used as a Linux box; minidock does not call it.

```bash
make docker-shell     # builds, then opens a root shell with minidock and an alpine image ready
make docker-test      # the test suite
make docker-bench     # the benchmarks above
```

On Linux directly (root, cgroup v2, kernel 5.14+, `tar` and `iptables`):

```bash
make
sudo ./build/minidock import alpine alpine-minirootfs.tar.gz   # from alpinelinux.org/downloads
sudo ./build/minidock run -t alpine sh
```

```
minidock run [options] IMAGE CMD...
  -d  detach            -m 64M  memory limit      -n NAME  name         -e K=V  environment
  -t  terminal          -c 0.5  CPU limit         -H HOST  hostname     -i  tiny init as PID 1
  -r  remove on exit    -p 100  process limit     -N  no network
minidock exec [-t] CONTAINER CMD...      minidock ps [-a]         minidock logs CONTAINER
minidock stop [-t SECS] CONTAINER...     minidock rm [-f] ...     minidock import NAME TAR
```

## How it works

```
 minidock run                                    container process
 ------------                                    -----------------
 lock; pick name and IP; set up bridge + NAT
 create cgroup, write the limits
 clone3(new namespaces, INTO_CGROUP) ----------> wait on a pipe
 create veth pair, peer inside the new netns
 write 1 byte to the pipe ---------------------> unshare the cgroup namespace
                                                 configure lo, eth0, default route
                                                 mount overlayfs, pivot_root, /proc /sys /dev
                                                 drop capabilities, set no_new_privs
 read the error pipe <--- EOF = exec worked ---- execve(command)
 record state; forward signals and pty; wait
 record exit code; delete cgroup and veth
```

| File | What it does |
|---|---|
| [`src/container.c`](src/container.c) | clone, root filesystem, privileges, pty, supervision, `exec` |
| [`src/net.c`](src/net.c) | bridge, veth, addresses and routes over raw rtnetlink; NAT via `iptables` |
| [`src/cgroup.c`](src/cgroup.c) | cgroup v2 limits, OOM detection, teardown |
| [`src/state.c`](src/state.c) | on-disk state, locking, liveness |
| [`src/main.c`](src/main.c) | command line |

### Design decisions

- **`pivot_root`, not `chroot`.** A root process can climb out of a chroot. After `pivot_root` and
  detaching the old root, the host filesystem is not in the mount namespace at all.
- **Pivot first, then mount `/proc`, `/dev` and write `/etc`.** Paths then resolve inside the container, so
  a symlink planted in an image cannot redirect a write to a host file.
- **`CLONE_INTO_CGROUP`.** The process is born inside its limits. Forking first and moving it afterwards
  leaves a window where it runs unlimited.
- **The cgroup namespace is unshared later than the others.** It is rooted at the caller's *current* cgroup,
  so doing it in `clone3` would root it at the parent's.
- **No daemon.** Each container has its own supervisor process, like `containerd-shim`. If a supervisor is
  killed, `PR_SET_PDEATHSIG` takes its container down with it, and the others are unaffected.
- **pidfds and start times, not bare PIDs.** PIDs get reused. `stop` and `exec` pin the process with a pidfd,
  then compare its start time with the recorded one before acting.
- **Exec errors travel over a close-on-exec pipe.** EOF means the command really started, so even
  `run -d` returns 127 for a missing command.
- **`CAP_MKNOD` is dropped**, unlike Docker's default. Docker pairs it with an eBPF device filter; without
  one, a container could create a node for the host's disk and read it.
- **The veth is deleted explicitly.** The kernel destroys network namespaces asynchronously, so a test
  that looked for leaks right after `rm` still found interfaces.

### Limitations

This is a learning project, not a security boundary for untrusted code.

- No user namespace: container root is host uid 0, restricted by capabilities.
- No seccomp filter, and no protection against overwriting the runtime binary (CVE-2019-5736).
- Images are single-layer tarballs. No registry pulls, image builds, volumes or published ports.
- IPv4 only, one fixed subnet (10.77.0.0/24), so at most 253 networked containers.
