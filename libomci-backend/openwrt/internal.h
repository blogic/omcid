/* SPDX-License-Identifier: LGPL-2.1-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef LIBOMCI_BACKEND_INTERNAL_H
#define LIBOMCI_BACKEND_INTERNAL_H

#include <syslog.h>

#include <libubox/blobmsg.h>
#include <libubus.h>

#include "libomci-backend/backend.h"

#define OB_NAME_MAX		32
#define OB_UBUS_TIMEOUT_MS	1000
#define OB_TYPE_DEVICE		"network-device"
#define OB_TYPE_INTERFACE	"network-interface"
#define OB_IPHOST_ZONE		"iphost"
#define OB_TYPE_FIREWALL	"firewall"
#define OB_TRACEROUTE_PORTS	"33434-33534"
#define OB_WAN_IFACE		"wan"
#define OB_WAN6_IFACE		"wan6"
#define OB_AGEING_S		300
#define OB_MTU_DEFAULT		1500

/**
 * struct ob_msg - a message of the bus being built
 * @buf: the blob of the message
 */
struct ob_msg {
	struct blob_buf buf;
};

extern char ob_name[OB_NAME_MAX];

void ob_rpc_start(void);
void ob_rpc_stop(void);
int ob_arg_u32(struct blob_attr *attr, uint32_t *out);
int ob_rpc_invoke(const char *object, const char *method, struct blob_attr *msg,
		  ubus_data_handler_t cb, void *priv);

void ob_trace_start(void);
void ob_trace_ubus(struct ubus_context *ctx);
void ob_trace_stop(void);

void ob_network_stop(void);
bool ob_network_valid(const struct ob_network *net);
bool ob_network_held(const struct blob_attr *held,
		     const struct blob_attr *sent);
void ob_network_fill(struct blob_buf *buf, const struct ob_network *net);

#endif
