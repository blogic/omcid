// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include <errno.h>
#include <string.h>
#include <unistd.h>

#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>

#include "libomci-apply/apply.h"

#define PACKET_RCVBUF	65536
#define PACKET_MACS	(2 * ETH_ALEN)
#define PACKET_TAG	4

#define LOAD_B(at)	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, at)
#define LOAD_H(at)	BPF_STMT(BPF_LD | BPF_H | BPF_ABS, at)
#define LOAD_IP(at)	BPF_STMT(BPF_LD | BPF_B | BPF_IND, at)
#define TAGS(len)	BPF_STMT(BPF_LDX | BPF_W | BPF_IMM, len)
#define SKIP(n)		BPF_STMT(BPF_JMP | BPF_JA, n)
#define EQUAL(k, t, f)	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, k, t, f)
#define ABOVE(k, t, f)	BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, k, t, f)
#define RETURN(k)	BPF_STMT(BPF_RET | BPF_K, k)

static int membership_filter_set(int fd, uint8_t dir)
{
	bool sent = dir == OA_EGRESS;
	struct sock_filter code[] = {
		LOAD_B(SKF_AD_OFF + SKF_AD_PKTTYPE),
		EQUAL(PACKET_OUTGOING, sent ? 0 : 31, sent ? 31 : 0),
		TAGS(0),
		LOAD_H(12),
		EQUAL(ETH_P_8021Q, 2, 0),
		EQUAL(ETH_P_8021AD, 1, 0),
		SKIP(7),
		TAGS(4),
		LOAD_H(16),
		EQUAL(ETH_P_8021Q, 2, 0),
		EQUAL(ETH_P_8021AD, 1, 0),
		SKIP(2),
		TAGS(8),
		LOAD_H(20),
		EQUAL(ETH_P_IP, 0, 2),
		LOAD_IP(23),
		EQUAL(IPPROTO_IGMP, 15, 16),
		EQUAL(ETH_P_IPV6, 0, 15),
		LOAD_IP(20),
		EQUAL(IPPROTO_ICMPV6, 0, 2),
		LOAD_IP(54),
		SKIP(6),
		EQUAL(IPPROTO_HOPOPTS, 0, 10),
		LOAD_IP(54),
		EQUAL(IPPROTO_ICMPV6, 0, 8),
		LOAD_IP(55),
		EQUAL(0, 0, 6),
		LOAD_IP(62),
		EQUAL(143, 3, 0),
		ABOVE(129, 0, 3),
		ABOVE(132, 2, 0),
		SKIP(0),
		RETURN(OA_PACKET_MAX),
		RETURN(0),
	};
	struct sock_fprog prog = {
		.len = sizeof(code) / sizeof(code[0]),
		.filter = code,
	};

	if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)))
		return -errno;
	return 0;
}

/**
 * oa_membership_open - listen to the IGMP and MLD frames of a device
 * @ifindex: the device
 * @dir: OA_INGRESS for the frames the device receives, OA_EGRESS for those
 *	 it sends
 *
 * The socket does not block. Its buffer holds PACKET_RCVBUF bytes; the
 * kernel drops what exceeds it. The filter is in place before the socket
 * takes its first frame.
 *
 * Return: the socket, or a negative errno.
 */
int oa_membership_open(unsigned int ifindex, uint8_t dir)
{
	int size = PACKET_RCVBUF / 2, one = 1, err;
	struct sockaddr_ll addr = {
		.sll_family = AF_PACKET,
		.sll_protocol = htons(ETH_P_ALL),
		.sll_ifindex = ifindex,
	};
	int fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0)
		return -errno;
	err = membership_filter_set(fd, dir);
	if (!err &&
	    (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) ||
	     setsockopt(fd, SOL_PACKET, PACKET_AUXDATA, &one, sizeof(one)) ||
	     bind(fd, (struct sockaddr *)&addr, sizeof(addr))))
		err = -errno;
	if (!err)
		return fd;
	close(fd);
	return err;
}

/**
 * oa_membership_mac - the MAC address of the device of a socket
 * @fd: a socket of oa_membership_open()
 * @mac: the address, written
 *
 * Return: 0, or a negative errno; -ENODEV when the device is gone.
 */
int oa_membership_mac(int fd, uint8_t *mac)
{
	struct sockaddr_ll addr;
	socklen_t len = sizeof(addr);

	if (getsockname(fd, (struct sockaddr *)&addr, &len))
		return -errno;
	if (addr.sll_halen != ETH_ALEN)
		return -ENODEV;
	memcpy(mac, addr.sll_addr, ETH_ALEN);
	return 0;
}

static size_t tag_restore(struct msghdr *msg, uint8_t *frame, size_t len)
{
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(msg);
	struct tpacket_auxdata aux;
	uint16_t tag[2];

	if (!cmsg || cmsg->cmsg_level != SOL_PACKET ||
	    cmsg->cmsg_type != PACKET_AUXDATA || len < PACKET_MACS)
		return len;
	memcpy(&aux, CMSG_DATA(cmsg), sizeof(aux));
	if (!(aux.tp_status & TP_STATUS_VLAN_VALID))
		return len;
	tag[0] = htons(aux.tp_status & TP_STATUS_VLAN_TPID_VALID ?
		       aux.tp_vlan_tpid : ETH_P_8021Q);
	tag[1] = htons(aux.tp_vlan_tci);
	memmove(frame + PACKET_MACS + PACKET_TAG, frame + PACKET_MACS,
		len - PACKET_MACS);
	memcpy(frame + PACKET_MACS, tag, sizeof(tag));
	return len + PACKET_TAG;
}

/**
 * oa_membership_recv - take one frame from a socket of oa_membership_open()
 * @fd: the socket
 * @frame: OA_PACKET_MAX bytes for the frame as it is on the wire, with its
 *	   tags
 *
 * Return: the length of the frame, 0 for a frame that is too long and is
 * dropped, or a negative errno; -EAGAIN when no frame waits.
 */
int oa_membership_recv(int fd, uint8_t *frame)
{
	union {
		struct cmsghdr align;
		uint8_t data[CMSG_SPACE(sizeof(struct tpacket_auxdata))];
	} control;
	struct iovec iov = {
		.iov_base = frame,
		.iov_len = OA_PACKET_MAX - PACKET_TAG,
	};
	struct msghdr msg = {
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = &control,
		.msg_controllen = sizeof(control),
	};
	ssize_t len = recvmsg(fd, &msg, 0);

	if (len < 0)
		return -errno;
	if (msg.msg_flags & MSG_TRUNC)
		return 0;
	return tag_restore(&msg, frame, len);
}

/**
 * oa_membership_send - send one frame out of the device of a socket
 * @fd: a socket of oa_membership_open()
 * @frame: the frame, with its MAC header and its tags
 * @len: its length
 *
 * The frame does not come back on @fd.
 *
 * Return: 0, or a negative errno.
 */
int oa_membership_send(int fd, const uint8_t *frame, size_t len)
{
	return send(fd, frame, len, 0) < 0 ? -errno : 0;
}
