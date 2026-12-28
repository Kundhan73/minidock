/* minidock - a small container runtime. Shared declarations. */
#ifndef MINIDOCK_H
#define MINIDOCK_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#define MD_ROOT    "/var/lib/minidock"
#define MD_CGROUP  "/sys/fs/cgroup/minidock"
#define MD_BRIDGE  "minidock0"
#define MD_SUBNET  0x0A4D0000u /* 10.77.0.0/24, host byte order */
#define MD_PREFIX  24
#define MD_GATEWAY (MD_SUBNET | 1u)

/* Everything persisted about a container (containers/<id>/state). */
struct container {
    char id[13];
    char name[64];
    char image[64];
    char status[16];              /* created | running | exited */
    char command[256];
    pid_t pid;                    /* container init, as seen from the host */
    unsigned long long pid_start; /* start time of pid: detects pid reuse */
    long long created, finished;
    int exit_code;
    bool oom_killed;
    uint32_t ip;                  /* host byte order, 0 = no network */
};

struct limits {
    long long memory;             /* bytes, 0 = unlimited */
    double cpus;                  /* 0 = unlimited */
    long pids;                    /* 0 = unlimited */
};

struct run_opts {
    struct limits lim;
    bool detach, tty, init, rm, net;
    const char *name, *hostname;
    char **env;                   /* extra KEY=VALUE, NULL terminated */
    const char *image;
    char **argv;
};

/* util.c */
extern int die_fd; /* >= 0 in a container child: report errors to the parent */
void die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
void warnx_(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
char *fmt(const char *f, ...) __attribute__((format(printf, 1, 2)));
int write_file(const char *path, const char *data);
char *read_file(const char *path);              /* NULL on error; caller frees */
void mkdir_p(const char *path);
int remove_tree(const char *path);
int run_cmd(bool quiet, const char *const argv[]); /* exit status */
bool valid_name(const char *s);
ssize_t read_full(int fd, void *buf, size_t n);
int pidfd_open_(pid_t pid);
int pidfd_send(int pidfd, int sig);
unsigned long long proc_start_time(pid_t pid);  /* 0 if the pid is gone */

/* state.c */
char *cpath(const struct container *c, const char *leaf);
int state_lock(void);
void state_unlock(int fd);
void state_save(const struct container *c);
bool state_load(const char *id, struct container *c);
void state_find(const char *ref, struct container *c); /* dies if missing */
int state_list(struct container **out);
bool container_alive(const struct container *c);

/* cgroup.c */
int cgroup_create(const char *id, const struct limits *l); /* returns dir fd */
int cgroup_open(const char *id);
bool cgroup_oom_killed(const char *id);
void cgroup_destroy(const char *id);

/* net.c */
void net_host_setup(void);
void net_attach(const char *id, pid_t pid);
void net_detach(const char *id);
void net_container_setup(uint32_t ip); /* runs inside the container netns */
char *ip_str(uint32_t ip);

/* container.c */
int container_run(const struct run_opts *o);
int container_exec(struct container *c, bool tty, char **argv);
void container_cleanup(const struct container *c);

#endif
