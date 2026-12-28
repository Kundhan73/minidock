/* Container networking over rtnetlink (no `ip` binary needed).
 *
 *   container netns            host netns
 *   eth0 10.77.0.N  <--veth-->  mdXXXXXXXX --+
 *                                            +-- minidock0 (bridge, 10.77.0.1)
 *   eth0 10.77.0.M  <--veth-->  mdYYYYYYYY --+        |
 *                                             iptables MASQUERADE -> uplink
 */
#define _GNU_SOURCE
#include "minidock.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>
#include <linux/veth.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct nlreq {
    struct nlmsghdr h;
    char body[1024];
};

static void *nl_begin(struct nlreq *r, int type, int flags, size_t bodylen)
{
    memset(r, 0, sizeof *r);
    r->h.nlmsg_type = (uint16_t)type;
    r->h.nlmsg_flags = (uint16_t)(NLM_F_REQUEST | NLM_F_ACK | flags);
    r->h.nlmsg_len = (uint32_t)NLMSG_LENGTH(bodylen);
    return NLMSG_DATA(&r->h);
}

static struct rtattr *nl_attr(struct nlreq *r, int type, const void *data, size_t len)
{
    struct rtattr *a = (void *)((char *)r + NLMSG_ALIGN(r->h.nlmsg_len));
    if (NLMSG_ALIGN(r->h.nlmsg_len) + RTA_SPACE(len) > sizeof *r)
        die("netlink message too long");
    a->rta_type = (uint16_t)type;
    a->rta_len = (uint16_t)RTA_LENGTH(len);
    if (len)
        memcpy(RTA_DATA(a), data, len);
    r->h.nlmsg_len = NLMSG_ALIGN(r->h.nlmsg_len) + (uint32_t)RTA_SPACE(len);
    return a;
}

static void nl_end_nest(struct nlreq *r, struct rtattr *a)
{
    a->rta_len = (uint16_t)((char *)r + r->h.nlmsg_len - (char *)a);
}

/* Send and wait for the kernel's ack. Returns 0 or -errno. */
static int nl_talk(struct nlreq *r)
{
    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (s < 0)
        return -errno;
    struct { struct nlmsghdr h; char buf[4096]; } resp;
    int rc = -EIO;
    if (send(s, r, r->h.nlmsg_len, 0) < 0)
        rc = -errno;
    else {
        ssize_t n;
        do n = recv(s, &resp, sizeof resp, 0);
        while (n < 0 && errno == EINTR);
        if (n >= (ssize_t)NLMSG_LENGTH(sizeof(struct nlmsgerr)) &&
            resp.h.nlmsg_type == NLMSG_ERROR)
            rc = ((struct nlmsgerr *)NLMSG_DATA(&resp.h))->error;
    }
    close(s);
    return rc;
}

static void check(const char *what, int rc, int ignore)
{
    if (rc && rc != -ignore)
        die("network: %s: %s", what, strerror(-rc));
}

static unsigned ifindex(const char *name)
{
    unsigned i = if_nametoindex(name);
    if (!i)
        die("network: no interface %s", name);
    return i;
}

static void link_up(const char *name, unsigned master)
{
    struct nlreq r;
    struct ifinfomsg *ifi = nl_begin(&r, RTM_NEWLINK, 0, sizeof *ifi);
    ifi->ifi_index = (int)ifindex(name);
    ifi->ifi_flags = ifi->ifi_change = IFF_UP;
    if (master)
        nl_attr(&r, IFLA_MASTER, &master, sizeof master);
    check("set link up", nl_talk(&r), 0);
}

static void addr_add(const char *name, uint32_t ip)
{
    struct nlreq r;
    struct ifaddrmsg *ifa = nl_begin(&r, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, sizeof *ifa);
    ifa->ifa_family = AF_INET;
    ifa->ifa_prefixlen = MD_PREFIX;
    ifa->ifa_index = ifindex(name);
    uint32_t be = htonl(ip), brd = htonl(MD_SUBNET | 0xFF);
    nl_attr(&r, IFA_LOCAL, &be, 4);
    nl_attr(&r, IFA_ADDRESS, &be, 4);
    nl_attr(&r, IFA_BROADCAST, &brd, 4);
    check("add address", nl_talk(&r), EEXIST);
}

static void ensure_rule(const char *const rule[])
{
    /* rule[] = iptables, [-t, table,] -C, chain, ... ; try -C, then -I. */
    if (run_cmd(true, rule) == 0)
        return;
    const char *add[24];
    int i = 0;
    for (; rule[i]; i++)
        add[i] = strcmp(rule[i], "-C") ? rule[i] : "-I";
    add[i] = NULL;
    if (run_cmd(true, add))
        warnx_("iptables rule failed; containers may not reach the internet");
}

/* Idempotent; the caller holds the state lock. */
void net_host_setup(void)
{
    if (!if_nametoindex(MD_BRIDGE)) {
        struct nlreq r;
        nl_begin(&r, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifinfomsg));
        nl_attr(&r, IFLA_IFNAME, MD_BRIDGE, sizeof MD_BRIDGE);
        struct rtattr *info = nl_attr(&r, IFLA_LINKINFO, NULL, 0);
        nl_attr(&r, IFLA_INFO_KIND, "bridge", 6);
        nl_end_nest(&r, info);
        check("create bridge", nl_talk(&r), EEXIST);
    }
    addr_add(MD_BRIDGE, MD_GATEWAY);
    link_up(MD_BRIDGE, 0);

    if (write_file("/proc/sys/net/ipv4/ip_forward", "1"))
        warnx_("cannot enable ip_forward: %s", strerror(errno));

    char *subnet = fmt("%s/%d", ip_str(MD_SUBNET), MD_PREFIX);
    ensure_rule((const char *[]){"iptables", "-w", "-t", "nat", "-C", "POSTROUTING", "-s",
                subnet, "!", "-o", MD_BRIDGE, "-j", "MASQUERADE", NULL});
    ensure_rule((const char *[]){"iptables", "-w", "-C", "FORWARD", "-i", MD_BRIDGE,
                "-j", "ACCEPT", NULL});
    ensure_rule((const char *[]){"iptables", "-w", "-C", "FORWARD", "-o", MD_BRIDGE, "-m",
                "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT", NULL});
    free(subnet);
}

/* Create the veth pair with its peer born directly inside the container's
 * network namespace, already called eth0. */
void net_attach(const char *id, pid_t pid)
{
    char host[IFNAMSIZ];
    snprintf(host, sizeof host, "md%.8s", id);

    struct nlreq r;
    nl_begin(&r, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, sizeof(struct ifinfomsg));
    nl_attr(&r, IFLA_IFNAME, host, strlen(host) + 1);
    struct rtattr *info = nl_attr(&r, IFLA_LINKINFO, NULL, 0);
    nl_attr(&r, IFLA_INFO_KIND, "veth", 4);
    struct rtattr *data = nl_attr(&r, IFLA_INFO_DATA, NULL, 0);
    struct ifinfomsg peer_ifi = {0};
    struct rtattr *peer = nl_attr(&r, VETH_INFO_PEER, &peer_ifi, sizeof peer_ifi);
    uint32_t p = (uint32_t)pid;
    nl_attr(&r, IFLA_IFNAME, "eth0", 5);
    nl_attr(&r, IFLA_NET_NS_PID, &p, sizeof p);
    nl_end_nest(&r, peer);
    nl_end_nest(&r, data);
    nl_end_nest(&r, info);
    check("create veth", nl_talk(&r), 0);
    link_up(host, ifindex(MD_BRIDGE));
}

/* The kernel also destroys the pair along with the namespace, but it does so
 * later, from a workqueue. Deleting it here makes `stop` and `rm` exact. */
void net_detach(const char *id)
{
    char host[IFNAMSIZ];
    snprintf(host, sizeof host, "md%.8s", id);
    if (!if_nametoindex(host))
        return;
    struct nlreq r;
    nl_begin(&r, RTM_DELLINK, 0, sizeof(struct ifinfomsg));
    nl_attr(&r, IFLA_IFNAME, host, strlen(host) + 1);
    nl_talk(&r); /* ENODEV: the kernel got there first */
}

void net_container_setup(uint32_t ip)
{
    link_up("lo", 0);
    if (!ip)
        return;
    addr_add("eth0", ip);
    link_up("eth0", 0);

    struct nlreq r; /* default via the bridge */
    struct rtmsg *rt = nl_begin(&r, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, sizeof *rt);
    rt->rtm_family = AF_INET;
    rt->rtm_table = RT_TABLE_MAIN;
    rt->rtm_protocol = RTPROT_BOOT;
    rt->rtm_scope = RT_SCOPE_UNIVERSE;
    rt->rtm_type = RTN_UNICAST;
    uint32_t gw = htonl(MD_GATEWAY);
    nl_attr(&r, RTA_GATEWAY, &gw, 4);
    check("add default route", nl_talk(&r), 0);
}

char *ip_str(uint32_t ip)
{
    static char buf[INET_ADDRSTRLEN];
    struct in_addr a = {htonl(ip)};
    inet_ntop(AF_INET, &a, buf, sizeof buf);
    return buf;
}
