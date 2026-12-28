/* Container lifecycle: clone into namespaces, build the root filesystem,
 * drop privileges, exec; then supervise until exit. */
#define _GNU_SOURCE
#include "minidock.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/close_range.h>
#include <linux/sched.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

/* ---------- code that runs inside the container, before exec ---------- */

/* die_fd is a CLOEXEC pipe: EOF on it tells the parent that exec succeeded. */

static void __attribute__((noreturn, format(printf, 2, 3)))
child_die(int code, const char *f, ...)
{
    char buf[512];
    va_list ap;
    buf[0] = (char)code;
    va_start(ap, f);
    int n = vsnprintf(buf + 1, sizeof buf - 1, f, ap);
    va_end(ap);
    if (n > (int)sizeof buf - 2)
        n = sizeof buf - 2;
    if (write(die_fd, buf, (size_t)n + 1) < 0) { /* parent is gone */ }
    _exit(code);
}

#define TRY(call) do { if ((call) < 0) child_die(125, "%s: %s", #call, strerror(errno)); } while (0)

static void mount_try(const char *src, const char *dst, const char *type,
                      unsigned long flags, const char *data)
{
    if (mkdir(dst, 0755) && errno != EEXIST)
        child_die(125, "mkdir %s: %s", dst, strerror(errno));
    if (mount(src, dst, type, flags, data))
        child_die(125, "mount %s on %s: %s", type, dst, strerror(errno));
}

static void setup_rootfs(const struct container *c)
{
    /* Mount events must not propagate back to the host. */
    TRY(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));

    /* Copy-on-write root: the image is the read-only lower layer; writes land
     * in this container's upper layer. The mount lives only in this mount
     * namespace, so the kernel drops it when the container dies. */
    char *merged = cpath(c, "merged");
    char *opts = fmt("lowerdir=" MD_ROOT "/images/%s,upperdir=" MD_ROOT
                     "/containers/%s/upper,workdir=" MD_ROOT "/containers/%s/work",
                     c->image, c->id, c->id);
    TRY(mount("overlay", merged, "overlay", MS_NODEV, opts));

    /* pivot_root(".", "."): stacks the old root on the new one, so it can be
     * detached without needing a put_old directory. Unlike chroot, afterwards
     * no path to the host filesystem exists in this namespace at all. */
    TRY(chdir(merged));
    TRY(syscall(SYS_pivot_root, ".", "."));
    TRY(umount2(".", MNT_DETACH));
    TRY(chdir("/"));

    /* From here every path resolves inside the container, so a malicious
     * symlink in the image cannot redirect these to the host. */
    mount_try("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    TRY(mount("/proc/sys", "/proc/sys", NULL, MS_BIND, NULL));
    TRY(mount(NULL, "/proc/sys", NULL,
              MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL));
    if (!access("/proc/sysrq-trigger", F_OK)) {
        TRY(mount("/proc/sysrq-trigger", "/proc/sysrq-trigger", NULL, MS_BIND, NULL));
        TRY(mount(NULL, "/proc/sysrq-trigger", NULL,
                  MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL));
    }
    mount_try("sysfs", "/sys", "sysfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    if (mount("cgroup2", "/sys/fs/cgroup", "cgroup2",
              MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) && errno != ENOENT)
        child_die(125, "mount cgroup2: %s", strerror(errno));

    mount_try("tmpfs", "/dev", "tmpfs", MS_NOSUID, "mode=755,size=64k");
    static const struct { const char *path; unsigned minor, major; } devs[] = {
        {"/dev/null", 3, 1}, {"/dev/zero", 5, 1}, {"/dev/full", 7, 1},
        {"/dev/random", 8, 1}, {"/dev/urandom", 9, 1}, {"/dev/tty", 0, 5},
    };
    mode_t old = umask(0);
    for (size_t i = 0; i < sizeof devs / sizeof *devs; i++)
        TRY(mknod(devs[i].path, S_IFCHR | 0666, makedev(devs[i].major, devs[i].minor)));
    umask(old);
    mount_try("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC,
              "newinstance,ptmxmode=0666,mode=0620,gid=5");
    mount_try("shm", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "mode=1777,size=64m");
    TRY(symlink("pts/ptmx", "/dev/ptmx"));
    TRY(symlink("/proc/self/fd", "/dev/fd"));
    TRY(symlink("/proc/self/fd/0", "/dev/stdin"));
    TRY(symlink("/proc/self/fd/1", "/dev/stdout"));
    TRY(symlink("/proc/self/fd/2", "/dev/stderr"));
}

static void write_etc(const char *hostname, uint32_t ip, const char *resolv)
{
    if (mkdir("/etc", 0755) && errno != EEXIST)
        child_die(125, "mkdir /etc: %s", strerror(errno));
    char *hosts = fmt("127.0.0.1\tlocalhost\n%s\t%s\n",
                      ip ? ip_str(ip) : "127.0.1.1", hostname);
    char *hn = fmt("%s\n", hostname);
    TRY(write_file("/etc/hosts", hosts));
    TRY(write_file("/etc/hostname", hn));
    if (ip)
        TRY(write_file("/etc/resolv.conf", resolv));
}

/* Root in the container is real uid 0 (no user namespace), so capabilities
 * are what keep it from touching the host. This is Docker's default set minus
 * MKNOD: without a device-cgroup program, MKNOD would let the container create
 * a node for the host's disk and read it. */
static void drop_privileges(void)
{
    static const int keep[] = {
        CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FSETID, CAP_FOWNER, CAP_NET_RAW,
        CAP_SETGID, CAP_SETUID, CAP_SETFCAP, CAP_SETPCAP,
        CAP_NET_BIND_SERVICE, CAP_SYS_CHROOT, CAP_KILL, CAP_AUDIT_WRITE,
    };
    uint64_t mask = 0;
    for (size_t i = 0; i < sizeof keep / sizeof *keep; i++)
        mask |= 1ull << keep[i];

    /* The bounding set caps what any later exec (even setuid) can regain. */
    for (int cap = 0; prctl(PR_CAPBSET_READ, cap, 0, 0, 0) >= 0; cap++)
        if (!(mask & (1ull << cap)))
            TRY(prctl(PR_CAPBSET_DROP, cap, 0, 0, 0));
    TRY(setgroups(0, NULL));
    TRY(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));

    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2] = {
        {(uint32_t)mask, (uint32_t)mask, 0},
        {(uint32_t)(mask >> 32), (uint32_t)(mask >> 32), 0},
    };
    TRY(syscall(SYS_capset, &h, d));
}

/* Open a pty from the container's own devpts and hand the master to the
 * parent over a unix socket (SCM_RIGHTS). */
static void setup_tty(int sock)
{
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC), zero = 0;
    TRY(master);
    TRY(ioctl(master, TIOCSPTLCK, &zero));
    int slave = ioctl(master, TIOCGPTPEER, O_RDWR | O_NOCTTY);
    TRY(slave);

    char ctl[CMSG_SPACE(sizeof(int))] = {0}, byte = 0;
    struct iovec iov = {&byte, 1};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1,
                       .msg_control = ctl, .msg_controllen = sizeof ctl};
    struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &master, sizeof(int));
    TRY(sendmsg(sock, &m, 0));
    close(master);

    TRY(setsid());
    TRY(ioctl(slave, TIOCSCTTY, 0));
    for (int i = 0; i < 3; i++)
        TRY(dup2(slave, i));
    if (slave > 2)
        close(slave);
}

static void __attribute__((noreturn)) exec_payload(char **argv)
{
    sigset_t none;
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, NULL);
    /* A leaked host directory fd would be a way out of the container
     * (CVE-2024-21626), so nothing above stderr survives the exec. */
    TRY(syscall(SYS_close_range, 3u, ~0u, CLOSE_RANGE_CLOEXEC));
    execvp(argv[0], argv);
    child_die(errno == ENOENT ? 127 : 126, "exec %s: %s", argv[0], strerror(errno));
}

/* --init: PID 1 has two special duties the payload rarely handles: signals
 * without a handler are ignored for it, and it must reap orphans. */
static void __attribute__((noreturn)) tiny_init(char **argv)
{
    sigset_t all;
    sigfillset(&all);
    sigprocmask(SIG_BLOCK, &all, NULL);
    pid_t child = fork();
    TRY(child);
    if (child == 0)
        exec_payload(argv);
    close(die_fd);
    for (;;) {
        siginfo_t si;
        int sig = sigwaitinfo(&all, &si);
        if (sig == SIGCHLD) {
            int st;
            pid_t p;
            while ((p = waitpid(-1, &st, WNOHANG)) > 0)
                if (p == child)
                    _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
        } else if (sig > 0 && si.si_code != SI_KERNEL) {
            /* SI_KERNEL = typed at the tty: the child already got it. */
            kill(child, sig);
        }
    }
}

struct child_args {
    const struct container *c;
    const struct run_opts *o;
    int go_fd, tty_fd, log_fd;
    const char *resolv;
};

static void __attribute__((noreturn)) child_main(const struct child_args *a)
{
    /* If the supervisor dies, do not leave an unsupervised container. */
    TRY(prctl(PR_SET_PDEATHSIG, SIGKILL));

    /* Wait until the parent has moved the veth into our netns. EOF = abort. */
    char go;
    if (read_full(a->go_fd, &go, 1) != 1)
        _exit(125);

    /* Unshared here, not in clone3: a cgroup namespace is rooted at the
     * caller's current cgroup, and only now are we inside the container's. */
    TRY(unshare(CLONE_NEWCGROUP));

    const char *hostname = a->o->hostname ? a->o->hostname : a->c->id;
    TRY(sethostname(hostname, strlen(hostname)));
    net_container_setup(a->c->ip);
    setup_rootfs(a->c);
    write_etc(hostname, a->c->ip, a->resolv);

    const char *term = getenv("TERM");
    char *termv = strdup(term ? term : "xterm");
    clearenv();
    setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1);
    setenv("HOME", "/root", 1);
    setenv("HOSTNAME", hostname, 1);
    if (a->o->tty)
        setenv("TERM", termv, 1);
    for (char **e = a->o->env; e && *e; e++)
        putenv(*e);

    if (a->o->tty)
        setup_tty(a->tty_fd);
    else if (a->log_fd >= 0) {
        TRY(dup2(a->log_fd, 1));
        TRY(dup2(a->log_fd, 2));
    }
    drop_privileges();
    if (a->o->init)
        tiny_init(a->o->argv);
    exec_payload(a->o->argv);
}

/* ---------- host side: supervise a child ---------- */

static struct termios saved_tio;
static bool tio_saved;

static void restore_tty(void)
{
    if (tio_saved)
        tcsetattr(0, TCSAFLUSH, &saved_tio);
    tio_saved = false;
}

static void copy_winsize(int master)
{
    struct winsize ws;
    if (!ioctl(0, TIOCGWINSZ, &ws))
        ioctl(master, TIOCSWINSZ, &ws);
}

static bool write_all(int fd, const char *b, ssize_t n)
{
    while (n > 0) {
        ssize_t w = write(fd, b, (size_t)n);
        if (w < 0 && errno == EINTR)
            continue;
        if (w < 0)
            return false;
        b += w;
        n -= w;
    }
    return true;
}

static int recv_fd(int sock)
{
    char ctl[CMSG_SPACE(sizeof(int))], byte;
    struct iovec iov = {&byte, 1};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1,
                       .msg_control = ctl, .msg_controllen = sizeof ctl};
    if (recvmsg(sock, &m, MSG_CMSG_CLOEXEC) <= 0 || !CMSG_FIRSTHDR(&m))
        return -1;
    int fd;
    memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof fd);
    return fd;
}

static void block_signals(sigset_t *set)
{
    sigemptyset(set);
    int sigs[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGWINCH, SIGUSR1, SIGUSR2};
    for (size_t i = 0; i < sizeof sigs / sizeof *sigs; i++)
        sigaddset(set, sigs[i]);
    sigprocmask(SIG_BLOCK, set, NULL);
}

/* Event loop: forward signals, shuttle pty bytes, return the exit code. */
static int supervise(pid_t child, int master, const sigset_t *set)
{
    int pfd = pidfd_open_(child);
    int sfd = signalfd(-1, set, SFD_CLOEXEC);
    if (pfd < 0 || sfd < 0)
        die("supervise: %s", strerror(errno));
    if (master >= 0) {
        copy_winsize(master);
        if (!tcgetattr(0, &saved_tio)) {
            tio_saved = true;
            atexit(restore_tty);
            struct termios raw = saved_tio;
            cfmakeraw(&raw);
            tcsetattr(0, TCSAFLUSH, &raw);
        }
    }
    struct pollfd p[4] = {{pfd, POLLIN, 0}, {sfd, POLLIN, 0},
                          {master, POLLIN, 0}, {master >= 0 ? 0 : -1, POLLIN, 0}};
    char buf[4096];
    for (;;) {
        if (poll(p, 4, -1) < 0) {
            if (errno == EINTR)
                continue;
            die("poll: %s", strerror(errno));
        }
        if (p[1].revents & POLLIN) {
            struct signalfd_siginfo si;
            if (read(sfd, &si, sizeof si) == sizeof si) {
                if (si.ssi_signo == SIGWINCH) {
                    if (master >= 0)
                        copy_winsize(master);
                } else
                    pidfd_send(pfd, (int)si.ssi_signo);
            }
        }
        if (p[2].revents) {
            ssize_t n = read(master, buf, sizeof buf);
            if (n > 0)
                write_all(1, buf, n);
            else
                p[2].fd = -1; /* EIO: every slave fd is closed */
        }
        if (p[3].revents) {
            ssize_t n = read(0, buf, sizeof buf);
            if (n > 0)
                write_all(master, buf, n);
            else {
                write_all(master, "\x04", 1); /* stdin EOF -> Ctrl-D */
                p[3].fd = -1;
            }
        }
        if (p[0].revents)
            break;
    }
    if (master >= 0) { /* drain output written just before exit */
        fcntl(master, F_SETFL, O_NONBLOCK);
        ssize_t n;
        while ((n = read(master, buf, sizeof buf)) > 0)
            write_all(1, buf, n);
    }
    restore_tty();
    int st;
    while (waitpid(child, &st, 0) < 0 && errno == EINTR)
        ;
    close(pfd);
    close(sfd);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

/* Fork straight into the target cgroup, so there is no window in which the
 * child runs unlimited. */
static pid_t clone_into(uint64_t ns_flags, int cgfd)
{
    struct clone_args ca = {
        .flags = ns_flags | CLONE_INTO_CGROUP,
        .exit_signal = SIGCHLD,
        .cgroup = (uint64_t)cgfd,
    };
    return (pid_t)syscall(SYS_clone3, &ca, sizeof ca);
}

/* Returns 0 if exec succeeded, otherwise the exit code to report. */
static int read_child_error(int fd)
{
    char buf[512];
    ssize_t n = read_full(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0)
        return 0;
    buf[n] = '\0';
    warnx_("%s", buf + 1);
    return (unsigned char)buf[0];
}

/* ---------- run ---------- */

static uint32_t alloc_ip(void)
{
    struct container *all;
    int n = state_list(&all);
    bool used[256] = {[0] = true, [1] = true, [255] = true};
    for (int i = 0; i < n; i++)
        if (all[i].ip && strcmp(all[i].status, "exited"))
            used[all[i].ip & 0xFF] = true;
    free(all);
    for (uint32_t h = 2; h < 255; h++)
        if (!used[h])
            return MD_SUBNET | h;
    die("no free container addresses");
}

/* Host resolvers on loopback (systemd-resolved) are unreachable from another
 * network namespace, so fall back to public DNS for those. */
static char *resolv_conf(void)
{
    char *s = read_file("/etc/resolv.conf");
    if (s && strstr(s, "nameserver") && !strstr(s, "nameserver 127."))
        return s;
    free(s);
    return strdup("nameserver 1.1.1.1\nnameserver 8.8.8.8\n");
}

static void create(const struct run_opts *o, struct container *c)
{
    memset(c, 0, sizeof *c);
    char *img = fmt(MD_ROOT "/images/%s", o->image);
    if (!valid_name(o->image) || access(img, F_OK))
        die("no such image: %s (see `minidock import`)", o->image);
    free(img);
    if (o->name && !valid_name(o->name))
        die("invalid container name: %s", o->name);

    unsigned char rnd[6];
    if (getrandom(rnd, sizeof rnd, 0) != sizeof rnd)
        die("getrandom failed");
    for (int i = 0; i < 6; i++)
        sprintf(c->id + 2 * i, "%02x", rnd[i]);
    snprintf(c->name, sizeof c->name, "%s", o->name ? o->name : c->id);
    snprintf(c->image, sizeof c->image, "%s", o->image);
    strcpy(c->status, "created");
    for (char **a = o->argv; *a; a++) {
        size_t len = strlen(c->command);
        snprintf(c->command + len, sizeof c->command - len, "%s%s", len ? " " : "", *a);
    }
    for (char *s = c->command; *s; s++)
        if (*s == '\n')
            *s = ' ';
    c->created = time(NULL);

    /* Name uniqueness, address allocation and bridge setup are one critical
     * section against concurrent `run`s. */
    int lk = state_lock();
    struct container *all;
    int n = state_list(&all);
    for (int i = 0; i < n; i++)
        if (!strcmp(all[i].name, c->name))
            die("container name already in use: %s", c->name);
    free(all);
    if (o->net) {
        net_host_setup();
        c->ip = alloc_ip();
    }
    const char *dirs[] = {"upper", "work", "merged"};
    for (int i = 0; i < 3; i++) {
        char *p = cpath(c, dirs[i]);
        mkdir_p(p);
        free(p);
    }
    state_save(c);
    state_unlock(lk);
}

/* Release kernel resources; safe to call repeatedly. The overlay mount has
 * already vanished with the mount namespace. */
void container_cleanup(const struct container *c)
{
    cgroup_destroy(c->id);
    if (c->ip)
        net_detach(c->id);
}

static void remove_dir(const struct container *c)
{
    char *d = cpath(c, "");
    if (remove_tree(d))
        warnx_("remove %s: %s", d, strerror(errno));
    free(d);
}

/* Undo a half-finished start when the supervisor die()s part way through. */
static const struct container *starting;
static pid_t starting_pid;

static void abort_start(void)
{
    if (!starting)
        return;
    if (starting_pid > 0) {
        kill(starting_pid, SIGKILL);
        waitpid(starting_pid, NULL, 0);
    }
    container_cleanup(starting);
    remove_dir(starting);
}

/* Start the container and supervise it. ready_fd >= 0 when detached. */
static int start_and_wait(const struct run_opts *o, struct container *c, int ready_fd)
{
    int go[2], err[2], tty[2] = {-1, -1}, log_fd = -1;
    starting = c;
    atexit(abort_start);
    if (pipe2(go, O_CLOEXEC) || pipe2(err, O_CLOEXEC) ||
        (o->tty && socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, tty)))
        die("pipe: %s", strerror(errno));
    if (o->detach) {
        char *p = cpath(c, "log");
        log_fd = open(p, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
        if (log_fd < 0)
            die("open %s: %s", p, strerror(errno));
        free(p);
    }
    char *resolv = resolv_conf();
    sigset_t set;
    block_signals(&set);

    int cgfd = cgroup_create(c->id, &o->lim);
    pid_t pid = clone_into(CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS |
                           CLONE_NEWIPC | CLONE_NEWNET, cgfd);
    if (pid < 0)
        die("clone3: %s", strerror(errno));
    if (pid == 0) {
        close(go[1]);
        close(err[0]);
        die_fd = err[1];
        struct child_args a = {c, o, go[0], tty[1], log_fd, resolv};
        child_main(&a);
    }
    starting_pid = pid;
    close(go[0]);
    close(err[1]);
    close(cgfd);
    if (tty[1] >= 0)
        close(tty[1]);
    free(resolv);

    /* The child is parked on the pipe: wire its network, then release it. */
    if (c->ip)
        net_attach(c->id, pid);
    if (write(go[1], "g", 1) != 1)
        warnx_("container died during setup");
    close(go[1]);

    int master = o->tty ? recv_fd(tty[0]) : -1;
    int fail = read_child_error(err[0]);
    starting = NULL;
    if (!fail) {
        c->pid = pid;
        c->pid_start = proc_start_time(pid);
        strcpy(c->status, "running");
        state_save(c);
        if (ready_fd >= 0) {
            if (write(ready_fd, "r", 1) != 1) { /* CLI went away; carry on */ }
            close(ready_fd);
            int null = open("/dev/null", O_RDWR);
            for (int i = 0; i < 3; i++)
                dup2(null, i);
        }
    }

    int code = supervise(pid, master, &set);
    c->oom_killed = cgroup_oom_killed(c->id);
    container_cleanup(c);
    if (fail || o->rm) {
        remove_dir(c);
        return fail ? fail : code;
    }
    c->exit_code = code;
    c->finished = time(NULL);
    c->pid = 0;
    strcpy(c->status, "exited");
    state_save(c);
    return code;
}

int container_run(const struct run_opts *o)
{
    struct container c;
    create(o, &c);
    if (!o->detach)
        return start_and_wait(o, &c, -1);

    /* Detached: a forked supervisor per container plays the role of
     * containerd-shim. The CLI waits only until the payload has exec'd. */
    int ready[2];
    if (pipe2(ready, O_CLOEXEC))
        die("pipe: %s", strerror(errno));
    pid_t p = fork();
    if (p < 0)
        die("fork: %s", strerror(errno));
    if (p == 0) {
        close(ready[0]);
        setsid();
        int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        dup2(null, 0);
        /* Holding the caller's stdout open would hang `id=$(minidock run -d)`. */
        dup2(null, 1);
        if (chdir("/")) { /* cannot fail */ }
        _exit(start_and_wait(o, &c, ready[1]));
    }
    close(ready[1]);
    char r;
    if (read_full(ready[0], &r, 1) != 1) {
        int st;
        waitpid(p, &st, 0);
        return WIFEXITED(st) ? WEXITSTATUS(st) : 125;
    }
    puts(c.id);
    return 0;
}

/* ---------- exec ---------- */

int container_exec(struct container *c, bool tty, char **argv)
{
    int pfd = pidfd_open_(c->pid);
    /* Check liveness after pinning the process with a pidfd: if the pid had
     * been recycled, the start time would not match. */
    if (pfd < 0 || !container_alive(c))
        die("container %s is not running", c->name);

    char *envp = fmt("/proc/%d/environ", c->pid);
    int envfd = open(envp, O_RDONLY | O_CLOEXEC);
    free(envp);
    static char env[65536];
    ssize_t envlen = envfd < 0 ? 0 : read_full(envfd, env, sizeof env - 1);

    int err[2], sock[2] = {-1, -1};
    if (pipe2(err, O_CLOEXEC) ||
        (tty && socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sock)))
        die("pipe: %s", strerror(errno));
    sigset_t set;
    block_signals(&set);

    int cgfd = cgroup_open(c->id);
    /* setns(PID) only affects children, so it goes before the clone. The
     * others go after it: once inside the container's cgroup namespace the
     * kernel would refuse a CLONE_INTO_CGROUP from outside that subtree. */
    if (setns(pfd, CLONE_NEWPID))
        die("setns: %s", strerror(errno));
    pid_t pid = clone_into(0, cgfd);
    if (pid < 0)
        die("clone3: %s", strerror(errno));
    if (pid == 0) {
        close(err[0]);
        die_fd = err[1];
        /* Until exec we are visible in the container's /proc while still
         * holding host resources: forbid ptrace and /proc/<pid>/ access. */
        TRY(prctl(PR_SET_DUMPABLE, 0, 0, 0, 0));
        char *term = strdup(getenv("TERM") ? getenv("TERM") : "xterm");
        TRY(setns(pfd, CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC |
                       CLONE_NEWNET | CLONE_NEWCGROUP));
        clearenv();
        for (char *e = env; e < env + envlen; e += strlen(e) + 1)
            if (strchr(e, '='))
                putenv(e);
        if (tty) {
            setenv("TERM", term, 1);
            setup_tty(sock[1]);
        }
        drop_privileges();
        exec_payload(argv);
    }
    close(err[1]);
    if (sock[1] >= 0)
        close(sock[1]);
    int master = tty ? recv_fd(sock[0]) : -1;
    int fail = read_child_error(err[0]);
    int code = supervise(pid, master, &set);
    return fail ? fail : code;
}
