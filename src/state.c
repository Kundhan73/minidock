/* On-disk container state. There is no daemon: every command reads these
 * files, and an flock serialises the operations that must be atomic. */
#define _GNU_SOURCE
#include "minidock.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>

char *cpath(const struct container *c, const char *leaf)
{
    return fmt(MD_ROOT "/containers/%s%s%s", c->id, *leaf ? "/" : "", leaf);
}

int state_lock(void)
{
    mkdir_p(MD_ROOT "/containers");
    int fd = open(MD_ROOT "/lock", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0)
        die("open lock: %s", strerror(errno));
    while (flock(fd, LOCK_EX))
        if (errno != EINTR)
            die("flock: %s", strerror(errno));
    return fd;
}

void state_unlock(int fd) { close(fd); }

/* Write to a temp file then rename, so readers never see a partial file. */
void state_save(const struct container *c)
{
    char *path = cpath(c, "state"), *tmp = cpath(c, "state.tmp");
    FILE *f = fopen(tmp, "we");
    if (!f)
        die("write %s: %s", tmp, strerror(errno));
    fprintf(f,
            "id=%s\nname=%s\nimage=%s\nstatus=%s\ncommand=%s\npid=%d\n"
            "pid_start=%llu\ncreated=%lld\nfinished=%lld\nexit_code=%d\n"
            "oom_killed=%d\nip=%u\n",
            c->id, c->name, c->image, c->status, c->command, c->pid,
            c->pid_start, c->created, c->finished, c->exit_code,
            c->oom_killed, c->ip);
    bool bad = ferror(f);
    if (fclose(f) || bad || rename(tmp, path))
        die("save state: %s", strerror(errno));
    free(path);
    free(tmp);
}

bool state_load(const char *id, struct container *c)
{
    memset(c, 0, sizeof *c);
    char *path = fmt(MD_ROOT "/containers/%s/state", id);
    FILE *f = fopen(path, "re");
    free(path);
    if (!f)
        return false;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = '\0';
        char *v = strchr(line, '=');
        if (!v)
            continue;
        *v++ = '\0';
#define STR(k) else if (!strcmp(line, #k)) snprintf(c->k, sizeof c->k, "%.*s", (int)sizeof c->k - 1, v)
        if (!strcmp(line, "pid")) c->pid = atoi(v);
        else if (!strcmp(line, "pid_start")) c->pid_start = strtoull(v, NULL, 10);
        else if (!strcmp(line, "created")) c->created = atoll(v);
        else if (!strcmp(line, "finished")) c->finished = atoll(v);
        else if (!strcmp(line, "exit_code")) c->exit_code = atoi(v);
        else if (!strcmp(line, "oom_killed")) c->oom_killed = atoi(v);
        else if (!strcmp(line, "ip")) c->ip = (uint32_t)strtoul(v, NULL, 10);
        STR(id); STR(name); STR(image); STR(status); STR(command);
#undef STR
    }
    fclose(f);
    return c->id[0] != '\0';
}

int state_list(struct container **out)
{
    *out = NULL;
    int n = 0;
    DIR *d = opendir(MD_ROOT "/containers");
    if (!d)
        return 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        struct container c;
        if (e->d_name[0] == '.' || !state_load(e->d_name, &c))
            continue;
        *out = realloc(*out, (size_t)(n + 1) * sizeof c);
        if (!*out)
            abort();
        (*out)[n++] = c;
    }
    closedir(d);
    return n;
}

void state_find(const char *ref, struct container *c)
{
    struct container *all;
    int n = state_list(&all), hit = -1, hits = 0;
    for (int i = 0; i < n; i++) {
        if (!strcmp(all[i].name, ref) || !strcmp(all[i].id, ref)) {
            hit = i;
            hits = 1;
            break;
        }
        if (*ref && !strncmp(all[i].id, ref, strlen(ref))) {
            hit = i;
            hits++;
        }
    }
    if (hits == 0)
        die("no such container: %s", ref);
    if (hits > 1)
        die("ambiguous id prefix: %s", ref);
    *c = all[hit];
    free(all);
}

/* A pid alone is not proof: the kernel reuses them. Compare start times. */
bool container_alive(const struct container *c)
{
    return !strcmp(c->status, "running") && c->pid > 0 &&
           proc_start_time(c->pid) == c->pid_start;
}
