#define _GNU_SOURCE
#include "minidock.h"

#include <dirent.h>
#include <errno.h>
#include <getopt.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char usage_text[] =
    "usage: minidock <command>\n"
    "  import NAME ROOTFS.tar        create an image from a root filesystem tarball\n"
    "  images                        list images\n"
    "  run [options] IMAGE CMD...    create and start a container\n"
    "      -d            detach (output goes to `minidock logs`)\n"
    "      -t            allocate a terminal\n"
    "      -m SIZE       memory limit, e.g. 64M\n"
    "      -c CPUS       CPU limit, e.g. 0.5\n"
    "      -p N          maximum number of processes\n"
    "      -n NAME       container name\n"
    "      -H HOST       hostname\n"
    "      -e KEY=VALUE  environment variable (repeatable)\n"
    "      -N            no network, loopback only\n"
    "      -i            run a tiny init as PID 1 (reaps zombies, forwards signals)\n"
    "      -r            remove the container when it exits\n"
    "  ps [-a]                       list running (or all) containers\n"
    "  exec [-t] CONTAINER CMD...    run a command in a running container\n"
    "  stop [-t SECS] CONTAINER...   SIGTERM, then SIGKILL after SECS (default 10)\n"
    "  logs CONTAINER                print a detached container's output\n"
    "  rm [-f] CONTAINER...          remove stopped containers\n";

static void __attribute__((noreturn)) usage(void)
{
    fputs(usage_text, stderr);
    exit(125);
}

static long long parse_size(const char *s)
{
    char *end;
    errno = 0;
    long long v = strtoll(s, &end, 10);
    int shift = 0;
    switch (*end) {
    case 'k': case 'K': shift = 10; end++; break;
    case 'm': case 'M': shift = 20; end++; break;
    case 'g': case 'G': shift = 30; end++; break;
    }
    if (errno || end == s || *end || v <= 0 || v > (1LL << 62) >> shift)
        die("invalid size: %s", s);
    return v << shift;
}

static int cmd_run(int argc, char **argv)
{
    struct run_opts o = {.net = true};
    char **env = calloc((size_t)argc + 1, sizeof *env);
    int nenv = 0, ch;
    char *end;
    /* '+': stop at the image, so the payload's own flags are left alone. */
    while ((ch = getopt(argc, argv, "+dtm:c:p:n:H:e:Nir")) != -1) {
        switch (ch) {
        case 'd': o.detach = true; break;
        case 't': o.tty = true; break;
        case 'm': o.lim.memory = parse_size(optarg); break;
        case 'c':
            o.lim.cpus = strtod(optarg, &end);
            /* The kernel's minimum quota is 1ms per period. */
            if (*end || !(o.lim.cpus >= 0.01 && o.lim.cpus <= 4096))
                die("invalid cpu limit: %s", optarg);
            break;
        case 'p':
            o.lim.pids = strtol(optarg, &end, 10);
            if (*end || o.lim.pids <= 0)
                die("invalid pids limit: %s", optarg);
            break;
        case 'n': o.name = optarg; break;
        case 'H': o.hostname = optarg; break;
        case 'e':
            if (!strchr(optarg, '=') || *optarg == '=')
                die("expected KEY=VALUE: %s", optarg);
            env[nenv++] = optarg;
            break;
        case 'N': o.net = false; break;
        case 'i': o.init = true; break;
        case 'r': o.rm = true; break;
        default: usage();
        }
    }
    if (argc - optind < 2)
        usage();
    if (o.detach && o.tty)
        die("-d and -t cannot be combined");
    if (o.hostname && (!*o.hostname || strlen(o.hostname) > 64))
        die("invalid hostname");
    o.env = env;
    o.image = argv[optind];
    o.argv = argv + optind + 1;
    return container_run(&o);
}

static void age(long long since, char *buf, size_t n)
{
    long long s = time(NULL) - since;
    if (s < 0) s = 0;
    if (s < 60) snprintf(buf, n, "%llds", s);
    else if (s < 3600) snprintf(buf, n, "%lldm", s / 60);
    else if (s < 86400) snprintf(buf, n, "%lldh", s / 3600);
    else snprintf(buf, n, "%lldd", s / 86400);
}

static int by_created(const void *a, const void *b)
{
    const struct container *x = a, *y = b;
    return (x->created < y->created) - (x->created > y->created);
}

static int cmd_ps(int argc, char **argv)
{
    bool all = argc > 1 && !strcmp(argv[1], "-a");
    struct container *cs;
    int n = state_list(&cs);
    if (n)
        qsort(cs, (size_t)n, sizeof *cs, by_created);
    printf("%-13s %-14s %-10s %-22s %-7s %-12s %s\n",
           "ID", "NAME", "IMAGE", "STATUS", "PID", "IP", "COMMAND");
    for (int i = 0; i < n; i++) {
        struct container *c = &cs[i];
        bool up = container_alive(c);
        if (!up && !all)
            continue;
        char st[64], t[24], pid[16] = "-";
        if (up) {
            age(c->created, t, sizeof t);
            snprintf(st, sizeof st, "Up %s", t);
            snprintf(pid, sizeof pid, "%d", c->pid);
        } else if (!strcmp(c->status, "exited")) {
            age(c->finished, t, sizeof t);
            snprintf(st, sizeof st, "Exited (%d) %s%s", c->exit_code, t,
                     c->oom_killed ? " OOM" : "");
        } else /* recorded as running but gone: its supervisor was killed */
            snprintf(st, sizeof st, "%s", !strcmp(c->status, "running") ? "Dead" : "Created");
        printf("%-13s %-14.14s %-10.10s %-22s %-7s %-12s %.40s\n", c->id, c->name,
               c->image, st, pid, up && c->ip ? ip_str(c->ip) : "-", c->command);
    }
    free(cs);
    return 0;
}

static void stop_one(struct container *c, int secs)
{
    int pfd = c->pid > 0 ? pidfd_open_(c->pid) : -1;
    if (pfd < 0 || !container_alive(c)) {
        if (pfd >= 0)
            close(pfd);
        return;
    }
    struct pollfd p = {pfd, POLLIN, 0};
    pidfd_send(pfd, SIGTERM);
    if (poll(&p, 1, secs * 1000) == 0) {
        /* Killing PID 1 makes the kernel kill its whole pid namespace. */
        pidfd_send(pfd, SIGKILL);
        poll(&p, 1, -1);
    }
    close(pfd);
    /* Let the supervisor record the exit code and release the cgroup. */
    for (int i = 0; i < 400; i++) {
        struct container now;
        if (!state_load(c->id, &now) || !strcmp(now.status, "exited"))
            return;
        usleep(5000);
    }
}

static int cmd_stop(int argc, char **argv)
{
    int secs = 10, ch;
    while ((ch = getopt(argc, argv, "t:")) != -1) {
        char *end = NULL;
        long v = ch == 't' ? strtol(optarg, &end, 10) : -1;
        if (!end || *end || v < 0 || v > 86400)
            usage();
        secs = (int)v;
    }
    if (optind == argc)
        usage();
    for (; optind < argc; optind++) {
        struct container c;
        state_find(argv[optind], &c);
        if (!container_alive(&c))
            die("container %s is not running", c.name);
        stop_one(&c, secs);
        puts(c.name);
    }
    return 0;
}

static int cmd_rm(int argc, char **argv)
{
    bool force = false;
    int ch;
    while ((ch = getopt(argc, argv, "f")) != -1) {
        if (ch != 'f')
            usage();
        force = true;
    }
    if (optind == argc)
        usage();
    for (; optind < argc; optind++) {
        struct container c;
        state_find(argv[optind], &c);
        if (container_alive(&c)) {
            if (!force)
                die("container %s is running; stop it or use rm -f", c.name);
            stop_one(&c, 0);
        }
        container_cleanup(&c); /* the supervisor may have been killed */
        char *d = cpath(&c, "");
        if (!access(d, F_OK) && remove_tree(d))
            die("remove %s: %s", d, strerror(errno));
        free(d);
        puts(c.name);
    }
    return 0;
}

static int cmd_exec(int argc, char **argv)
{
    bool tty = false;
    int ch;
    while ((ch = getopt(argc, argv, "+t")) != -1) {
        if (ch != 't')
            usage();
        tty = true;
    }
    if (argc - optind < 2)
        usage();
    struct container c;
    state_find(argv[optind], &c);
    return container_exec(&c, tty, argv + optind + 1);
}

static int cmd_logs(int argc, char **argv)
{
    if (argc != 2)
        usage();
    struct container c;
    state_find(argv[1], &c);
    char *p = cpath(&c, "log");
    FILE *f = fopen(p, "re");
    if (!f)
        die("no logs for %s (only detached containers are logged)", c.name);
    char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0)
        fwrite(buf, 1, n, stdout);
    fclose(f);
    free(p);
    return 0;
}

static int cmd_import(int argc, char **argv)
{
    if (argc != 3)
        usage();
    if (!valid_name(argv[1]))
        die("invalid image name: %s", argv[1]);
    if (access(argv[2], R_OK))
        die("%s: %s", argv[2], strerror(errno));
    char *dst = fmt(MD_ROOT "/images/%s", argv[1]);
    if (!access(dst, F_OK))
        die("image %s already exists", argv[1]);
    /* Unpack aside and rename, so a failed import never looks like an image. */
    char *tmp = fmt(MD_ROOT "/images/.import-%d", getpid());
    mkdir_p(tmp);
    if (run_cmd(false, (const char *[]){"tar", "--numeric-owner", "-xpf", argv[2],
                                        "-C", tmp, NULL}) ||
        rename(tmp, dst)) {
        remove_tree(tmp);
        die("import failed");
    }
    puts(argv[1]);
    return 0;
}

static int cmd_images(void)
{
    DIR *d = opendir(MD_ROOT "/images");
    struct dirent *e;
    while (d && (e = readdir(d)))
        if (e->d_name[0] != '.')
            puts(e->d_name);
    if (d)
        closedir(d);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2)
        usage();
    const char *cmd = argv[1];
    if (!strcmp(cmd, "help") || !strcmp(cmd, "--help")) {
        fputs(usage_text, stdout);
        return 0;
    }
    if (geteuid() != 0)
        die("must run as root");
    argc--;
    argv++;
    if (!strcmp(cmd, "run")) return cmd_run(argc, argv);
    if (!strcmp(cmd, "ps")) return cmd_ps(argc, argv);
    if (!strcmp(cmd, "stop")) return cmd_stop(argc, argv);
    if (!strcmp(cmd, "exec")) return cmd_exec(argc, argv);
    if (!strcmp(cmd, "rm")) return cmd_rm(argc, argv);
    if (!strcmp(cmd, "logs")) return cmd_logs(argc, argv);
    if (!strcmp(cmd, "import")) return cmd_import(argc, argv);
    if (!strcmp(cmd, "images")) return cmd_images();
    usage();
}
