#!/bin/sh
# Prepare a privileged Docker container to act as the "host" for minidock.
# cgroup v2 only lets a non-root cgroup enable controllers for its children
# when it holds no processes itself, so move ours into a leaf first.
set -e
mkdir -p /sys/fs/cgroup/host
for p in $(cat /sys/fs/cgroup/cgroup.procs); do
    echo "$p" > /sys/fs/cgroup/host/cgroup.procs 2>/dev/null || true
done
[ -d /var/lib/minidock/images/alpine ] || {
    mkdir -p /var/lib/minidock/images/alpine
    tar -xf /opt/alpine.tar -C /var/lib/minidock/images/alpine
}
ln -sf /src/build/minidock /usr/local/bin/minidock
exec "$@"
