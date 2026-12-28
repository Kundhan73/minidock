#!/bin/bash
# End-to-end tests. Needs root on Linux with cgroup v2 and an "alpine" image.
# On any machine with Docker: make docker-test
MD=${MD:-/src/build/minidock}
pass=0 fail=0
ok()   { pass=$((pass+1)); printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { fail=$((fail+1)); printf '  \033[31mFAIL\033[0m %s\n       got: %s\n' "$1" "$2"; }
is()   { [ "$2" == "$3" ] && ok "$1" || bad "$1" "'$2' (want '$3')"; }
like() { [[ "$2" =~ $3 ]] && ok "$1" || bad "$1" "'$2' (want /$3/)"; }
run()  { "$MD" run -r "$@" 2>&1; }

echo "isolation"
is   "payload is PID 1"                "$(run alpine sh -c 'echo $$')" 1
is   "sees only its own processes"     "$(run alpine sh -c 'ls -d /proc/[0-9]* | wc -l')" 3 # sh, ls, wc
is   "own hostname"                    "$(run -H box alpine hostname)" box
touch /tmp/host-secret
like "host files are unreachable"      "$(run alpine ls /tmp/host-secret)" "No such file"
is   "no host mounts are visible"      "$(run alpine sh -c 'grep -c /src /proc/mounts')" 0
like "cgroup namespace hides the path" "$(run alpine cat /proc/self/cgroup)" '^0::/$'
for ns in pid mnt uts ipc net cgroup; do
    [ "$(run alpine readlink /proc/self/ns/$ns)" != "$(readlink /proc/self/ns/$ns)" ] \
        && ok "separate $ns namespace" || bad "separate $ns namespace" same
done
exec 9</
is   "caller's open fds do not leak in" "$(run alpine sh -c 'ls /proc/1/fd | tr "\n" " "')" "0 1 2 "
exec 9<&-

echo "filesystem"
run alpine sh -c 'echo pwned > /etc/motd; rm -rf /home; echo hi > /new'  >/dev/null
is   "writes never reach the image"    "$(run alpine sh -c 'ls -d /home /new 2>/dev/null')" /home
like "/sys is read-only"               "$(run alpine sh -c 'echo 1 > /sys/fs/cgroup/cgroup.freeze')" "Read-only"
like "/proc/sys is read-only"          "$(run alpine sh -c 'echo x > /proc/sys/kernel/hostname')" "Read-only"
is   "/dev/null works"                 "$(run alpine sh -c 'echo x > /dev/null; stat -c %F /dev/null')" "character special file"

echo "privileges"
is   "capabilities are dropped"        "$(run alpine sh -c 'grep CapEff /proc/self/status | cut -f2')" "00000000a00425fb"
like "cannot mount"                    "$(run alpine mount -t tmpfs none /mnt)" "ermission denied|not permitted"
like "cannot create device nodes"      "$(run alpine mknod /d b 254 0)" "not permitted"
is   "no_new_privs is set"             "$(run alpine sh -c 'grep NoNewPrivs /proc/self/status | cut -f2')" 1

echo "resource limits"
is   "memory limit: OOM-killed"        "$("$MD" run -r -m 32M alpine tail /dev/zero >/dev/null 2>&1; echo $?)" 137
"$MD" run -n oom -m 32M alpine tail /dev/zero >/dev/null 2>&1
like "ps reports the OOM kill"         "$("$MD" ps -a | grep oom)" "Exited \(137\).*OOM"; "$MD" rm oom >/dev/null
like "pids limit: fork bomb contained" "$(run -p 10 alpine sh -c 'for i in $(seq 30); do sleep 1 & done; wait')" "can.t fork"
like "cpu limit is applied"            "$(run -c 0.5 alpine cat /sys/fs/cgroup/cpu.max)" "^50000 100000$"

echo "networking"
is   "gets an address on the bridge"   "$(run alpine sh -c 'ip -4 -o addr show eth0 | grep -o "10.77.0.[0-9]*/24"')" 10.77.0.2/24
like "reaches the gateway"             "$(run alpine ping -c1 -W2 10.77.0.1)" "1 packets received"
"$MD" run -d -n web alpine sh -c 'while :; do echo from-web | nc -l -p 80; done' >/dev/null
webip=$("$MD" ps | awk '$2=="web"{print $7}')
sleep 0.3
is   "container to container"          "$(run alpine sh -c "nc -w 2 $webip 80 </dev/null")" from-web
like "-N gives loopback only"          "$(run -N alpine ping -c1 -W1 10.77.0.1)" "unreachable"
if curl -sf -m 5 -o /dev/null http://example.com; then
    like "reaches the internet via NAT + DNS" "$(run alpine wget -T 8 -qO- http://example.com)" "Example Domain"
else echo "  skip internet test (host is offline)"; fi

echo "exec"
webpid=$("$MD" ps | awk '$2=="web"{print $6}')
for ns in pid net mnt uts ipc cgroup; do
    is "joins the $ns namespace"        "$("$MD" exec web readlink /proc/self/ns/$ns)" "$(readlink /proc/"$webpid"/ns/$ns)"
done
is   "sees the container's PID 1"      "$("$MD" exec web sh -c 'tr "\0" " " </proc/1/cmdline | cut -c1-5')" "sh -c"
like "joins the container's cgroup"    "$("$MD" exec web cat /proc/self/cgroup)" '^0::/$'
is   "returns the exit code"           "$("$MD" exec web sh -c 'exit 42'; echo $?)" 42
is   "has dropped capabilities too"    "$("$MD" exec web sh -c 'grep CapEff /proc/self/status | cut -f2')" "00000000a00425fb"
is   "pty: stdin is a terminal"        "$(python3 - "$MD" <<'P'
import pty, sys, os
out = b""
def rd(fd):
    global out
    b = os.read(fd, 1024); out += b; return b""
pid, fd = pty.fork()
if pid == 0:
    os.execv(sys.argv[1], [sys.argv[1], "exec", "-t", "web", "sh", "-c", "tty; stty size"])
import fcntl, termios, struct
try:
    while True: 
        b = os.read(fd, 1024)
        if not b: break
        out += b
except OSError: pass
os.waitpid(pid, 0)
print(out.decode().split()[0])
P
)" /dev/pts/0

echo "lifecycle"
"$MD" stop -t 1 web >/dev/null; "$MD" rm web >/dev/null
"$MD" run -d -n t1 alpine sh -c 'trap "echo bye; exit 3" TERM; echo hello; while :; do sleep 0.1; done' >/dev/null
sleep 0.3
like "ps shows it running"             "$("$MD" ps)" "t1 .*Up "
"$MD" stop t1 >/dev/null
is   "stop: SIGTERM is handled"        "$("$MD" logs t1 | tr '\n' ' ')" "hello bye "
like "exit code is recorded"           "$("$MD" ps -a)" "t1 .*Exited \(3\)"
like "duplicate name is refused"       "$("$MD" run -n t1 alpine true 2>&1)" "already in use"
"$MD" rm t1 >/dev/null
"$MD" run -d -n t2 alpine sleep 1000 >/dev/null
s=$(date +%s%N); "$MD" stop -t 1 t2 >/dev/null; ms=$(( ($(date +%s%N)-s)/1000000 ))
[ $ms -ge 1000 ] && [ $ms -lt 1500 ] && ok "stop: SIGKILL after the timeout (${ms} ms)" || bad "SIGKILL after timeout" "$ms ms"
"$MD" rm t2 >/dev/null
"$MD" run -d -i -n t3 alpine sleep 1000 >/dev/null
s=$(date +%s%N); "$MD" stop t3 >/dev/null; ms=$(( ($(date +%s%N)-s)/1000000 ))
[ $ms -lt 500 ] && ok "-i forwards SIGTERM, stops at once (${ms} ms)" || bad "-i forwards SIGTERM" "$ms ms"
"$MD" rm t3 >/dev/null
is   "-i reaps orphaned zombies"       "$(run -i alpine sh -c '(sleep 0.1 &) ; sleep 0.4; grep -l "State:.Z" /proc/[0-9]*/status 2>/dev/null | wc -l')" 0
is   "missing command exits 127"       "$(run alpine nope >/dev/null; echo $?)" 127
is   "same when detached"              "$("$MD" run -d alpine nope >/dev/null 2>&1; echo $?)" 127
is   "exit code passes through"        "$("$MD" run -r alpine sh -c 'exit 7'; echo $?)" 7
like "path traversal image refused"    "$(run ../../etc true)" "no such image"
"$MD" run -d -n t4 alpine sleep 1000 >/dev/null
p=$("$MD" ps | awk '$2=="t4"{print $6}')
kill -9 "$(ps -o ppid= -p "$p" | tr -d ' ')"; sleep 0.2
like "killed supervisor takes the container down" "$(ps -p "$p" >/dev/null || echo gone)" gone
like "ps shows it as dead"             "$("$MD" ps -a)" "t4 .*Dead"
"$MD" rm t4 >/dev/null

echo "concurrency"
for i in $(seq 20); do "$MD" run -d -n c$i alpine sleep 1000 >/dev/null & done; wait
is   "20 parallel starts, all running" "$("$MD" ps | grep -c Up)" 20
is   "all addresses are unique"        "$("$MD" ps | grep -o '10\.77\.0\.[0-9]*' | sort -u | wc -l)" 20
"$MD" rm -f $(seq -f 'c%g' 20) >/dev/null

echo "leaks"
"$MD" rm $("$MD" ps -a | awk 'NR>1{print $1}') >/dev/null 2>&1
is   "no container directories"        "$(ls /var/lib/minidock/containers | wc -l)" 0
is   "no cgroups"                      "$(find /sys/fs/cgroup/minidock -mindepth 1 -type d | wc -l)" 0
is   "no veth interfaces"              "$(ip -o link | grep -c ' md[0-9a-f]\{8\}@')" 0
is   "no overlay mounts"               "$(grep -c /var/lib/minidock/containers /proc/mounts)" 0
is   "no leftover processes"           "$(pgrep -c minidock)" 0

echo; echo "$pass passed, $fail failed"; [ $fail -eq 0 ]
