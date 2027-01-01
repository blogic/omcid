// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stdio.h>
#include <string.h>

#include <libubox/ulog.h>
#include <libubox/utils.h>
#include <udebug.h>

#include "internal.h"

#define TRACE_ETH_P_OMCI	0x88b5
#define TRACE_RING_NAME_MAX	(OB_NAME_MAX + 8)

/**
 * enum trace_ring - the udebug rings of the daemon
 * @TRACE_RING_LOG: the log lines
 * @TRACE_RING_OMCI: the OMCI PDUs, as Ethernet frames
 * @__TRACE_RING_MAX: the number of rings
 */
enum trace_ring {
	TRACE_RING_LOG,
	TRACE_RING_OMCI,
	__TRACE_RING_MAX,
};

static const uint8_t trace_mac_onu[6] = { 0x02, 'O', 'N', 'U', 0, 0 };
static const uint8_t trace_mac_olt[6] = { 0x02, 'O', 'L', 'T', 0, 0 };

static char ring_names[__TRACE_RING_MAX][TRACE_RING_NAME_MAX];

static struct udebug_buf_meta ring_meta[__TRACE_RING_MAX] = {
	[TRACE_RING_LOG] = {
		.name = ring_names[TRACE_RING_LOG],
		.format = UDEBUG_FORMAT_STRING,
	},
	[TRACE_RING_OMCI] = {
		.name = ring_names[TRACE_RING_OMCI],
		.format = UDEBUG_FORMAT_PACKET,
		.sub_format = UDEBUG_DLT_ETHERNET,
	},
};

static struct udebug ud;
static struct udebug_ubus ud_ubus;
static struct udebug_buf ud_bufs[__TRACE_RING_MAX];
static struct udebug_ubus_ring ud_rings[__TRACE_RING_MAX] = {
	[TRACE_RING_LOG] = {
		.buf = &ud_bufs[TRACE_RING_LOG],
		.meta = &ring_meta[TRACE_RING_LOG],
		.default_entries = 1024,
		.default_size = 64 * 1024,
	},
	[TRACE_RING_OMCI] = {
		.buf = &ud_bufs[TRACE_RING_OMCI],
		.meta = &ring_meta[TRACE_RING_OMCI],
		.default_entries = 2048,
		.default_size = 512 * 1024,
	},
};

/**
 * trace_config - apply the ring configuration udebug sent
 * @ctx: the udebug ubus client
 * @data: the configuration
 * @enabled: whether udebug is enabled
 */
static void trace_config(struct udebug_ubus *ctx, struct blob_attr *data,
			 bool enabled)
{
	udebug_ubus_apply_config(&ud, ud_rings, ARRAY_SIZE(ud_rings), data,
				 enabled);
}

/**
 * ob_trace_start - name the rings after the daemon and open them
 *
 * The log ring takes every log line from then on.
 */
void ob_trace_start(void)
{
	snprintf(ring_names[TRACE_RING_LOG], TRACE_RING_NAME_MAX, "%s_log",
		 ob_name);
	snprintf(ring_names[TRACE_RING_OMCI], TRACE_RING_NAME_MAX, "%s_omci",
		 ob_name);
	udebug_init(&ud);
	udebug_auto_connect(&ud, NULL);
	ulog_udebug(&ud_bufs[TRACE_RING_LOG]);
}

/**
 * ob_trace_ubus - take the ring configuration from the bus
 * @ctx: the bus
 *
 * Only the first call subscribes; libubus renews the subscription after a
 * reconnect.
 */
void ob_trace_ubus(struct ubus_context *ctx)
{
	if (ud_ubus.ubus)
		return;
	udebug_ubus_init(&ud_ubus, ctx, ob_name, trace_config);
}

/**
 * ob_trace_stop - close the rings and leave the bus
 */
void ob_trace_stop(void)
{
	ulog_udebug(NULL);
	udebug_ubus_free(&ud_ubus);
	udebug_free(&ud);
}

/**
 * ob_trace_frame - record one OMCI PDU in the frame ring
 * @pdu: the PDU as it crossed the OMCI channel of the pon family
 * @len: its length
 * @tx: true for a PDU the ONU sent
 *
 * Each PDU gets an Ethernet header with the protocol 0x88b5, so a capture
 * opens as Ethernet with the direction in the addresses.
 */
void ob_trace_frame(const uint8_t *pdu, size_t len, bool tx)
{
	struct udebug_buf *buf = &ud_bufs[TRACE_RING_OMCI];
	uint8_t hdr[14];

	if (!udebug_buf_valid(buf))
		return;
	memcpy(hdr, tx ? trace_mac_olt : trace_mac_onu, 6);
	memcpy(hdr + 6, tx ? trace_mac_onu : trace_mac_olt, 6);
	hdr[12] = TRACE_ETH_P_OMCI >> 8;
	hdr[13] = TRACE_ETH_P_OMCI & 0xff;
	udebug_entry_init(buf);
	udebug_entry_append(buf, hdr, sizeof(hdr));
	udebug_entry_append(buf, pdu, len);
	udebug_entry_add(buf);
}
