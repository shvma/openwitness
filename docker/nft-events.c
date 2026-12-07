/* Report netfilter ruleset notifications from this network namespace. */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

static void system_error(const char *message)
{
    perror(message);
    exit(EXIT_FAILURE);
}

static void stream_error(const char *message)
{
    fprintf(stderr, "%s\n", message);
    exit(EXIT_FAILURE);
}

static void flush_output(void)
{
    if (fflush(stdout) == EOF)
        system_error("event output");
}

int main(void)
{
    const struct sockaddr_nl subscription = {
        .nl_family = AF_NETLINK,
        .nl_groups = 1U << (NFNLGRP_NFTABLES - 1),
    };
    const int receive_buffer = 512 * 1024;
    int socket_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (socket_fd < 0)
        system_error("netfilter socket");
    if (setsockopt(socket_fd, SOL_SOCKET, SO_RCVBUF, &receive_buffer, sizeof(receive_buffer)) < 0)
        system_error("netfilter receive buffer");
    if (bind(socket_fd, (const struct sockaddr *)&subscription, sizeof(subscription)) < 0)
        system_error("netfilter multicast subscription");

    if (puts("{\"kind\":\"ready\"}") == EOF)
        system_error("event readiness");
    flush_output();

    for (;;) {
        union {
            struct nlmsghdr alignment;
            unsigned char bytes[65536];
        } buffer;
        struct sockaddr_nl sender = {0};
        struct iovec vector = {
            .iov_base = buffer.bytes,
            .iov_len = sizeof(buffer.bytes),
        };
        struct msghdr message = {
            .msg_name = &sender,
            .msg_namelen = sizeof(sender),
            .msg_iov = &vector,
            .msg_iovlen = 1,
        };
        ssize_t length = recvmsg(socket_fd, &message, 0);
        if (length < 0) {
            if (errno == EINTR)
                continue;
            system_error("netfilter receive");
        }
        if (length == 0 || (message.msg_flags & (MSG_TRUNC | MSG_CTRUNC)))
            stream_error("empty or truncated netfilter datagram");
        if (message.msg_namelen != sizeof(sender) || sender.nl_family != AF_NETLINK || sender.nl_pid != 0)
            stream_error("unexpected netfilter sender");

        int remaining = (int)length;
        const struct nlmsghdr *header = (const struct nlmsghdr *)buffer.bytes;
        for (; NLMSG_OK(header, remaining); header = NLMSG_NEXT(header, remaining)) {
            if (header->nlmsg_type == NLMSG_OVERRUN)
                stream_error("netfilter event stream overflow");
            if (NFNL_SUBSYS_ID(header->nlmsg_type) != NFNL_SUBSYS_NFTABLES ||
                header->nlmsg_len < NLMSG_LENGTH(sizeof(struct nfgenmsg)))
                stream_error("invalid nftables notification");

            const struct nfgenmsg *event = NLMSG_DATA(header);
            unsigned int operation = NFNL_MSG_TYPE(header->nlmsg_type);
            if (event->version != NFNETLINK_V0 || operation == NFT_MSG_TRACE)
                stream_error("unexpected nftables notification");
            if (printf("{\"kind\":\"mutation\",\"operation\":%u}\n", operation) < 0)
                system_error("event output");
        }
        if (remaining != 0)
            stream_error("malformed netfilter message length");
        flush_output();
    }
}
