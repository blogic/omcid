/* SPDX-License-Identifier: LGPL-2.1-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef LIBOMCI_BACKEND_H
#define LIBOMCI_BACKEND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <net/if.h>
#include <syslog.h>

#define OB_LOG_STDERR		(1u << 0)

#define OB_READ			(1u << 0)
#define OB_WRITE		(1u << 1)
#define OB_ERROR		(1u << 2)

#define OB_BRIDGES_MAX		8
#define OB_PORTS_MAX		64
#define OB_IFACES_MAX		64
#define OB_METHOD_ARGS_MAX	4

/**
 * enum ob_iface_role - what an interface of the network set is for
 * @OB_IFACE_L2: a network device that no bridge takes, raised without an
 *		 address
 * @OB_IFACE_WAN: the device of the WAN, by DHCP and DHCPv6
 * @OB_IFACE_HOST: an IP host interface in the iphost zone
 */
enum ob_iface_role {
	OB_IFACE_L2,
	OB_IFACE_WAN,
	OB_IFACE_HOST,
};

struct ob_fd;
struct ob_timer;
struct ob_msg;
struct ob_req;

/**
 * typedef ob_fd_cb - see the events of a watched descriptor
 * @priv: the argument the caller gave ob_fd_add()
 * @events: OB_READ, OB_WRITE and OB_ERROR as they occurred
 */
typedef void (*ob_fd_cb)(void *priv, unsigned int events);
/**
 * typedef ob_timer_cb - see a timer expire
 * @priv: the argument the caller gave ob_timer_new()
 */
typedef void (*ob_timer_cb)(void *priv);
/**
 * typedef ob_method_cb - answer a call of a method on the bus
 * @priv: the argument the caller gave ob_object_add()
 * @req: the call, for ob_req_u32()
 * @reply: the reply to fill
 *
 * Return: 0, or a negative errno.
 */
typedef int (*ob_method_cb)(void *priv, const struct ob_req *req,
			    struct ob_msg *reply);
/**
 * typedef ob_image_cb - see the verdict of the check of an image
 * @priv: the argument the caller gave ob_image_verify()
 * @slot: the image slot
 * @ok: true when the image passed
 * @version: the version the check found in the image, NULL when it found
 *           none or the image failed
 */
typedef void (*ob_image_cb)(void *priv, unsigned int slot, bool ok,
			    const char *version);

/**
 * struct ob_method - a method of an object on the bus
 * @name: the name of the method
 * @cb: answers a call
 * @args: the names of the unsigned integer arguments, NULL after the last
 */
struct ob_method {
	const char *name;
	ob_method_cb cb;
	const char *args[OB_METHOD_ARGS_MAX];
};

/**
 * struct ob_brport - the flags of a bridge port
 * @learning: the port learns source addresses
 * @unicast_flood: the port floods unknown unicast
 * @mcast_flood: the port floods unknown multicast
 * @bcast_flood: the port floods broadcast
 * @isolated: the port does not forward to another isolated port
 * @mcast_router: the multicast router mode of the port
 */
struct ob_brport {
	bool learning;
	bool unicast_flood;
	bool mcast_flood;
	bool bcast_flood;
	bool isolated;
	uint8_t mcast_router;
};

/**
 * struct ob_bridge_stp - the spanning tree of a bridge
 * @enabled: the bridge runs a spanning tree
 * @priority: the bridge priority
 * @max_age: the maximum age in seconds, or 0 for the default
 * @hello_time: the hello time in seconds, or 0 for the default
 * @forward_delay: the forward delay in seconds, or 0 for the default
 */
struct ob_bridge_stp {
	bool enabled;
	uint16_t priority;
	uint8_t max_age;
	uint8_t hello_time;
	uint8_t forward_delay;
};

/**
 * struct ob_port - a port of a bridge
 * @name: the network device
 * @flags: its bridge port flags
 * @mtu: its MTU, or 0 for the default
 * @enabled: the port is up
 */
struct ob_port {
	char name[IFNAMSIZ];
	struct ob_brport flags;
	unsigned int mtu;
	bool enabled;
};

/**
 * struct ob_bridge - a bridge with its ports
 * @name: the name of the bridge device
 * @portless: the bridge comes up without a port and has no IPv6
 * @ageing: the aging time in seconds, or 0 for the default of 300
 * @mac_set: @mac holds the hardware address of the bridge device
 * @mac: the hardware address
 * @stp: the spanning tree
 * @n_ports: the number of entries in @ports
 * @ports: the ports
 */
struct ob_bridge {
	char name[IFNAMSIZ];
	bool portless;
	uint32_t ageing;
	bool mac_set;
	uint8_t mac[6];
	struct ob_bridge_stp stp;
	unsigned int n_ports;
	struct ob_port ports[OB_PORTS_MAX];
};

/**
 * struct ob_iface - an interface of the network set
 * @name: the interface name; the WAN takes the names wan and wan6
 * @device: the network device of the interface
 * @role: what the interface is for, an enum ob_iface_role value
 * @path: what carries the WAN service, 0 for nothing
 * @dhcp: a host interface takes its address by DHCP
 * @ping: a host interface answers ICMP echo requests
 * @traceroute: a host interface answers traceroute probes
 * @address: the static IPv4 address of a host interface
 * @mask: its netmask
 * @gateway: its gateway, or 0 for none
 * @dns: its DNS servers, 0 for none
 *
 * The addresses are in host byte order.
 */
struct ob_iface {
	char name[IFNAMSIZ];
	char device[IFNAMSIZ];
	uint8_t role;
	uint32_t path;
	bool dhcp;
	bool ping;
	bool traceroute;
	uint32_t address;
	uint32_t mask;
	uint32_t gateway;
	uint32_t dns[2];
};

/**
 * struct ob_network - the bridges and interfaces the stack wants
 * @n_bridges: the number of entries in @bridges
 * @bridges: the bridges
 * @n_ifaces: the number of entries in @ifaces
 * @ifaces: the interfaces
 */
struct ob_network {
	unsigned int n_bridges;
	struct ob_bridge bridges[OB_BRIDGES_MAX];
	unsigned int n_ifaces;
	struct ob_iface ifaces[OB_IFACES_MAX];
};

/**
 * struct ob_iface_status - the IPv4 state of an interface
 * @up: the interface is up
 * @address: its address
 * @mask: its netmask
 * @gateway: the gateway of its default route
 * @dns: its first two DNS servers
 *
 * The addresses are in host byte order, 0 for none.
 */
struct ob_iface_status {
	bool up;
	uint32_t address;
	uint32_t mask;
	uint32_t gateway;
	uint32_t dns[2];
};

int ob_init(const char *name, unsigned int flags);
void ob_run(void);
void ob_stop(void);
void ob_done(void);

struct ob_fd *ob_fd_add(int fd, unsigned int events, ob_fd_cb cb, void *priv);
int ob_fd_events(struct ob_fd *watch, unsigned int events);
void ob_fd_del(struct ob_fd *watch);

struct ob_timer *ob_timer_new(ob_timer_cb cb, void *priv);
void ob_timer_set(struct ob_timer *timer, unsigned int ms);
void ob_timer_cancel(struct ob_timer *timer);
void ob_timer_free(struct ob_timer *timer);

void ob_log(int priority, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));
void ob_log_threshold(int priority);

void ob_trace_frame(const uint8_t *pdu, size_t len, bool tx);

int ob_object_add(const char *name, const struct ob_method *methods,
		  unsigned int n_methods, void *priv);
int ob_req_u32(const struct ob_req *req, const char *name, uint32_t *out);
void ob_msg_u8(struct ob_msg *msg, const char *name, uint8_t value);
void ob_msg_u32(struct ob_msg *msg, const char *name, uint32_t value);
void ob_msg_u64(struct ob_msg *msg, const char *name, uint64_t value);
void ob_msg_string(struct ob_msg *msg, const char *name, const char *value);
void *ob_msg_table_open(struct ob_msg *msg, const char *name);
void ob_msg_table_close(struct ob_msg *msg, void *cookie);
void *ob_msg_array_open(struct ob_msg *msg, const char *name);
void ob_msg_array_close(struct ob_msg *msg, void *cookie);
struct ob_msg *ob_event_begin(void);
void ob_event_send(const char *name, struct ob_msg *msg);

int ob_network_publish(const struct ob_network *net);
void ob_network_retry(void);
void ob_network_reconcile(void);
int ob_iface_status(const char *name, struct ob_iface_status *out);

int ob_config_load(const char *package);
unsigned int ob_config_count(const char *type);
const char *ob_config_get(const char *type, unsigned int index,
			  const char *option);
void ob_config_free(void);

int ob_image_begin(unsigned int slot, uint32_t size);
int ob_image_write(unsigned int slot, uint32_t offset, const uint8_t *data,
		   size_t len);
int ob_image_verify(unsigned int slot, ob_image_cb done, void *priv);
void ob_image_discard(unsigned int slot);

void ob_reboot(void);
int ob_factory_reset(const char *vendor);
int ob_reboot_request(unsigned int depth, unsigned int image);
int ob_onu_disabled_get(bool *disabled);
int ob_onu_disabled_set(bool disabled);

#endif
