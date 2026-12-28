/* cgroup v2: one directory per container under /sys/fs/cgroup/minidock. */
#define _GNU_SOURCE
#include "minidock.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CONTROLLERS "+memory +cpu +pids"

static void set(const char *id, const char *file, const char *val)
{
    char *p = fmt(MD_CGROUP "/%s/%s", id, file);
    if (write_file(p, val))
        die("%s = %s: %s", p, val, strerror(errno));
    free(p);
}

int cgroup_create(const char *id, const struct limits *l)
{
    if (access("/sys/fs/cgroup/cgroup.controllers", F_OK))
        die("cgroup v2 is not mounted at /sys/fs/cgroup");
    /* A controller must be enabled in every ancestor's subtree_control
     * before its files appear in the child. */
    if (write_file("/sys/fs/cgroup/cgroup.subtree_control", CONTROLLERS))
        die("enable cgroup controllers: %s", strerror(errno));
    mkdir_p(MD_CGROUP);
    if (write_file(MD_CGROUP "/cgroup.subtree_control", CONTROLLERS))
        die("enable cgroup controllers: %s", strerror(errno));

    char *dir = fmt(MD_CGROUP "/%s", id);
    if (mkdir(dir, 0755))
        die("mkdir %s: %s", dir, strerror(errno));
    free(dir);

    char buf[64];
    if (l->memory) {
        snprintf(buf, sizeof buf, "%lld", l->memory);
        set(id, "memory.max", buf);
        /* Without this the container would swap instead of hitting its cap.
         * The file is absent when the kernel has no swap accounting. */
        char *sw = fmt(MD_CGROUP "/%s/memory.swap.max", id);
        if (!access(sw, F_OK))
            set(id, "memory.swap.max", "0");
        free(sw);
    }
    if (l->cpus > 0) {
        /* quota/period in microseconds: 0.5 CPU = 50ms every 100ms. */
        snprintf(buf, sizeof buf, "%lld 100000", (long long)(l->cpus * 100000));
        set(id, "cpu.max", buf);
    }
    if (l->pids) {
        snprintf(buf, sizeof buf, "%ld", l->pids);
        set(id, "pids.max", buf);
    }
    return cgroup_open(id);
}

int cgroup_open(const char *id)
{
    char *dir = fmt(MD_CGROUP "/%s", id);
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        die("open %s: %s", dir, strerror(errno));
    free(dir);
    return fd;
}

bool cgroup_oom_killed(const char *id)
{
    char *p = fmt(MD_CGROUP "/%s/memory.events", id);
    char *s = read_file(p);
    char *k = s ? strstr(s, "oom_kill ") : NULL;
    bool hit = k && atoi(k + 9) > 0;
    free(s);
    free(p);
    return hit;
}

void cgroup_destroy(const char *id)
{
    char *kill = fmt(MD_CGROUP "/%s/cgroup.kill", id);
    char *dir = fmt(MD_CGROUP "/%s", id);
    if (!access(dir, F_OK)) {
        write_file(kill, "1");
        /* rmdir says EBUSY until the last killed task has been reaped. */
        for (int i = 0; rmdir(dir) && errno == EBUSY && i < 200; i++)
            usleep(5000);
    }
    free(kill);
    free(dir);
}
