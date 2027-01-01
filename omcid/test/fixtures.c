// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include "model/model.h"
#include "omci/frame.h"
#include "seed.h"
#include "test/fixtures.h"

static struct mib fx_default;

struct mib *fx_mib = &fx_default;
struct omcid_config fx_cfg = {
	.uni = { { "lan1" } },
	.n_uni = 1,
	.veip = true,
	.veip_device = "pon0",
};

/**
 * inst - create a managed entity instance in the fixture MIB
 * @class_id: the managed entity class
 * @instance: the managed entity instance
 *
 * The instance counts as created by the OLT.
 *
 * Return: the instance, or NULL when the class is unknown or the MIB has no
 * room for it.
 */
struct mib_inst *inst(uint16_t class_id, uint16_t instance)
{
	const struct me_class *cls = me_class_find(class_id);

	if (!cls)
		return NULL;
	return mib_inst_create(fx_mib, cls, instance, ME_CREATED_BY_OLT);
}

/**
 * attr - set an integer attribute of an instance
 * @me: the instance, or NULL
 * @number: the attribute number
 * @value: the value
 *
 * A NULL instance is ignored, so that a failed inst() needs no check.
 */
void attr(struct mib_inst *me, unsigned int number, uint64_t value)
{
	if (me)
		mib_attr_uint_set(me, number, value);
}

/**
 * queue - add a priority queue of the HGU VEIP service
 * @instance: the managed entity instance of the queue
 * @tcont: the T-CONT of the related port
 * @priority: the priority of the related port
 * @sched: the traffic scheduler pointer
 * @weight: the weight
 */
static void queue(uint16_t instance, uint16_t tcont, uint16_t priority,
		  uint16_t sched, uint8_t weight)
{
	struct mib_inst *me = inst(ME_CLASS_PRIORITY_QUEUE, instance);
	uint8_t related[4];

	omci_set_u16(related, tcont);
	omci_set_u16(related + 2, priority);
	mib_attr_set(me, 6, related);
	attr(me, 7, sched);
	attr(me, 8, weight);
}

/**
 * vlan_row - add a row to an extended VLAN tagging operation
 * @evtocd: the extended VLAN tagging operation configuration data
 * @f_outer_prio: the filter outer priority
 * @f_outer_vid: the filter outer VID
 * @f_inner_prio: the filter inner priority
 * @f_inner_vid: the filter inner VID
 * @f_tpid: the filter TPID/DEI code of both tags
 * @f_eth: the filter Ethertype
 * @remove: the number of tags to remove
 * @t_outer_prio: the treatment outer priority
 * @t_outer_vid: the treatment outer VID
 * @t_outer_tpid: the treatment outer TPID/DEI code
 * @t_inner_prio: the treatment inner priority
 * @t_inner_vid: the treatment inner VID
 * @t_inner_tpid: the treatment inner TPID/DEI code
 *
 * The row goes into the received frame VLAN tagging operation table of
 * ITU-T G.988 clause 9.3.13.
 */
void vlan_row(struct mib_inst *evtocd, uint8_t f_outer_prio,
	      uint16_t f_outer_vid, uint8_t f_inner_prio, uint16_t f_inner_vid,
	      uint8_t f_tpid, uint8_t f_eth, uint8_t remove,
	      uint8_t t_outer_prio, uint16_t t_outer_vid, uint8_t t_outer_tpid,
	      uint8_t t_inner_prio, uint16_t t_inner_vid, uint8_t t_inner_tpid)
{
	uint8_t row[16];

	omci_set_u32(row, (uint32_t)f_outer_prio << 28 |
		     (uint32_t)f_outer_vid << 15 | (uint32_t)f_tpid << 12);
	omci_set_u32(row + 4, (uint32_t)f_inner_prio << 28 |
		     (uint32_t)f_inner_vid << 15 | (uint32_t)f_tpid << 12 |
		     f_eth);
	omci_set_u32(row + 8, (uint32_t)remove << 30 |
		     (uint32_t)t_outer_prio << 16 | (uint32_t)t_outer_vid << 3 |
		     t_outer_tpid);
	omci_set_u32(row + 12, (uint32_t)t_inner_prio << 16 |
		     (uint32_t)t_inner_vid << 3 | t_inner_tpid);
	mib_row_add(evtocd, 6, row, sizeof(row));
}

/**
 * mib_fill - the HGU VEIP service
 * @sched_policy: the policy of the traffic scheduler
 *
 * The MIB holds one T-CONT with a traffic scheduler and eight priority
 * queues; a traffic descriptor; GEM port 2306 behind an 802.1p mapper that
 * sends every P-bit to it; bridge 0 with the mapper port and the VEIP port;
 * an extended VLAN tagging operation on the VEIP with four rules.
 */
void mib_fill(uint8_t sched_policy)
{
	struct mib_inst *me;
	unsigned int i;

	mib_init(fx_mib);
	me = inst(ME_CLASS_TCONT, 0x8001);
	attr(me, 1, 1024);
	me = inst(ME_CLASS_TRAFFIC_SCHEDULER, 0x8001);
	attr(me, 1, 0x8001);
	attr(me, 3, sched_policy);
	for (i = 0; i < 8; i++)
		queue(0x8008 + i, 0x8001, i, 0x8001, i + 1);

	me = inst(ME_CLASS_TRAFFIC_DESCRIPTOR, 1);
	attr(me, 1, 100000);
	attr(me, 2, 200000);
	attr(me, 3, 20000);
	attr(me, 4, 40000);

	me = inst(ME_CLASS_GEM_CTP, 1);
	attr(me, 1, 2306);
	attr(me, 2, 0x8001);
	attr(me, 3, GEM_DIR_BIDIR);
	attr(me, 4, 0x800c);
	attr(me, 5, 1);
	attr(me, 8, 1);
	attr(me, 10, 1);

	me = inst(ME_CLASS_GEM_IWTP, 1);
	attr(me, 1, 1);
	attr(me, 2, IWTP_OPTION_MAPPER);

	me = inst(ME_CLASS_MAPPER, 1);
	for (i = 0; i < 8; i++)
		attr(me, 2 + i, 1);
	attr(me, 10, MAPPER_UNMARKED_DEFAULT_PBIT);
	attr(me, 12, 0);
	attr(me, 13, 0);

	inst(ME_CLASS_BRIDGE, 0);
	me = inst(ME_CLASS_BRIDGE_PORT, 1);
	attr(me, 3, BRIDGE_PORT_TP_MAPPER);
	attr(me, 4, 1);
	me = inst(ME_CLASS_VEIP, 0x0201);
	me = inst(ME_CLASS_BRIDGE_PORT, 2);
	attr(me, 3, BRIDGE_PORT_TP_VEIP);
	attr(me, 4, 0x0201);

	me = inst(ME_CLASS_EVTOCD, 0x0201);
	attr(me, 1, EVTOCD_ASSOC_VEIP);
	attr(me, 3, 0x8100);
	attr(me, 4, 0x88a8);
	attr(me, 5, EVTOCD_DS_INVERSE);
	attr(me, 7, 0x0201);
	vlan_row(me, 15, 4096, 15, 4096, 0, 0, 0, 15, 0, 0, 0, 100,
		 EVTOCD_TPID_8100);
	vlan_row(me, 15, 4096, 14, 4096, 0, 0, 0, 15, 0, 0, 15, 0, 0);
	vlan_row(me, 14, 4096, 14, 4096, 0, 0, 0, 15, 0, 0, 15, 0, 0);
	vlan_row(me, 15, 4096, 8, 200, 0, 0, 1, 15, 0, 0, 5, 300,
		 EVTOCD_TPID_OUTPUT_DEI0);
}

/**
 * sfu_fill - the SFU bridge
 *
 * The MIB holds one T-CONT; GEM port 3000 with a downstream traffic
 * descriptor; a bridge with the first UNI and the GEM port; a VLAN tagging
 * filter for VID 100 on the UNI port; an extended VLAN tagging operation on
 * the UNI that tags untagged frames with VID 100.
 */
void sfu_fill(void)
{
	struct mib_inst *me;
	uint8_t list[24] = { 0 };

	mib_init(fx_mib);
	me = inst(ME_CLASS_TCONT, 0x8001);
	attr(me, 1, 1024);
	me = inst(ME_CLASS_TRAFFIC_DESCRIPTOR, 2);
	attr(me, 1, 500000);
	attr(me, 3, 30000);
	me = inst(ME_CLASS_GEM_CTP, 2);
	attr(me, 1, 3000);
	attr(me, 2, 0x8001);
	attr(me, 3, GEM_DIR_BIDIR);
	attr(me, 9, 2);
	me = inst(ME_CLASS_GEM_IWTP, 2);
	attr(me, 1, 2);
	attr(me, 2, IWTP_OPTION_BRIDGE);

	me = inst(ME_CLASS_BRIDGE, 1);
	attr(me, BRIDGE_LEARNING, 1);
	me = inst(ME_CLASS_BRIDGE_PORT, 0x0101);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 1);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_PPTP_UNI);
	attr(me, BRIDGE_PORT_TP_POINTER, 0x0101);
	me = inst(ME_CLASS_BRIDGE_PORT, 0x0102);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 1);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_GEM_IWTP);
	attr(me, BRIDGE_PORT_TP_POINTER, 2);

	me = inst(ME_CLASS_VLAN_FILTER, 0x0101);
	omci_set_u16(list, 100);
	mib_attr_set(me, 1, list);
	attr(me, 2, 0x10);
	attr(me, 3, 1);

	me = inst(ME_CLASS_EVTOCD, 0x0101);
	attr(me, 1, EVTOCD_ASSOC_PPTP_ETH_UNI);
	attr(me, 3, 0x8100);
	attr(me, 4, 0x8100);
	attr(me, 5, EVTOCD_DS_INVERSE);
	attr(me, 7, 0x0101);
	vlan_row(me, 15, 4096, 15, 4096, 0, 0, 0, 15, 0, 0, 0, 100,
		 EVTOCD_TPID_8100);
}

/**
 * sfu_mapper_fill - the SFU bridge with an 802.1p mapper on the GEM side
 *
 * The GEM bridge port of sfu_fill() points at an 802.1p mapper instead:
 * P-bits 0 to 3 go to GEM port 3000 and P-bits 4 to 7 to GEM port 3001;
 * untagged frames take the default P-bit 0.
 */
void sfu_mapper_fill(void)
{
	struct mib_inst *me;
	unsigned int pbit;

	sfu_fill();
	me = inst(ME_CLASS_GEM_CTP, 5);
	attr(me, 1, 3001);
	attr(me, 2, 0x8001);
	attr(me, 3, GEM_DIR_BIDIR);
	me = inst(ME_CLASS_GEM_IWTP, 5);
	attr(me, 1, 5);
	attr(me, 2, IWTP_OPTION_MAPPER);
	me = mib_inst_find(fx_mib, ME_CLASS_GEM_IWTP, 2);
	attr(me, 2, IWTP_OPTION_MAPPER);
	me = inst(ME_CLASS_MAPPER, 7);
	for (pbit = 0; pbit < 8; pbit++)
		attr(me, 2 + pbit, pbit < 4 ? 2 : 5);
	attr(me, 10, MAPPER_UNMARKED_DEFAULT_PBIT);
	attr(me, 12, 0);
	me = mib_inst_find(fx_mib, ME_CLASS_BRIDGE_PORT, 0x0102);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_MAPPER);
	attr(me, BRIDGE_PORT_TP_POINTER, 7);
}

/**
 * uni_mapper_fill - an 802.1p mapper directly associated with the first UNI
 *
 * The MIB holds one T-CONT; GEM ports 3000 and 3001 behind interworking
 * termination points of option 5; mapper 7 of TP type 1 on the first UNI,
 * P-bits 0 to 3 to GEM port 3000 and 4 to 7 to GEM port 3001, untagged
 * frames by the default P-bit 0; no MAC bridge; an extended VLAN tagging
 * operation on the UNI that tags untagged frames with VID 100.
 */
void uni_mapper_fill(void)
{
	struct mib_inst *me;
	unsigned int pbit;

	mib_init(fx_mib);
	attr(inst(ME_CLASS_TCONT, 0x8001), 1, 1024);
	for (pbit = 0; pbit < 2; pbit++) {
		me = inst(ME_CLASS_GEM_CTP, 2 + pbit);
		attr(me, 1, 3000 + pbit);
		attr(me, 2, 0x8001);
		attr(me, 3, GEM_DIR_BIDIR);
		me = inst(ME_CLASS_GEM_IWTP, 2 + pbit);
		attr(me, 1, 2 + pbit);
		attr(me, 2, IWTP_OPTION_MAPPER);
	}
	me = inst(ME_CLASS_MAPPER, 7);
	attr(me, MAPPER_TP_POINTER, seed_uni_instance(0));
	for (pbit = 0; pbit < 8; pbit++)
		attr(me, 2 + pbit, pbit < 4 ? 2 : 3);
	attr(me, 10, MAPPER_UNMARKED_DEFAULT_PBIT);
	attr(me, 12, 0);
	attr(me, MAPPER_TP_TYPE, MAPPER_TP_PPTP_ETH_UNI);

	me = inst(ME_CLASS_EVTOCD, 0x0101);
	attr(me, 1, EVTOCD_ASSOC_PPTP_ETH_UNI);
	attr(me, 3, 0x8100);
	attr(me, 4, 0x8100);
	attr(me, 5, EVTOCD_DS_INVERSE);
	attr(me, 7, seed_uni_instance(0));
	vlan_row(me, 15, 4096, 15, 4096, 0, 0, 0, 15, 0, 0, 0, 100,
		 EVTOCD_TPID_8100);
}

/**
 * iphost_fill - the IP host service
 * @with_uni: true to add the first UNI to the bridge of the IP host
 *
 * The MIB holds one T-CONT; GEM port 2309; an IP host with DHCP and a fixed
 * MAC address; a bridge with the IP host port and the GEM port; an extended
 * VLAN tagging operation on the IP host that tags untagged frames with
 * VID 7.
 */
void iphost_fill(bool with_uni)
{
	static const uint8_t mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x03 };
	struct mib_inst *me;

	mib_init(fx_mib);
	me = inst(ME_CLASS_TCONT, 0x8002);
	attr(me, 1, 1283);
	me = inst(ME_CLASS_TRAFFIC_DESCRIPTOR, 3);
	attr(me, 1, 250000);
	attr(me, 3, 30000);
	me = inst(ME_CLASS_GEM_CTP, 3);
	attr(me, 1, 2309);
	attr(me, 2, 0x8002);
	attr(me, 3, GEM_DIR_BIDIR);
	attr(me, 9, 3);
	me = inst(ME_CLASS_GEM_IWTP, 3);
	attr(me, 1, 3);
	attr(me, 2, IWTP_OPTION_BRIDGE);

	me = inst(ME_CLASS_IP_HOST, 1);
	attr(me, IPHOST_OPTIONS, IPHOST_OPTION_DHCP);
	mib_attr_set(me, IPHOST_MAC, mac);

	me = inst(ME_CLASS_BRIDGE, 2);
	me = inst(ME_CLASS_BRIDGE_PORT, 0x0201);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 2);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_IPHOST);
	attr(me, BRIDGE_PORT_TP_POINTER, 1);
	me = inst(ME_CLASS_BRIDGE_PORT, 0x0202);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 2);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_GEM_IWTP);
	attr(me, BRIDGE_PORT_TP_POINTER, 3);
	if (with_uni) {
		me = inst(ME_CLASS_BRIDGE_PORT, 0x0203);
		attr(me, BRIDGE_PORT_BRIDGE_ID, 2);
		attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_PPTP_UNI);
		attr(me, BRIDGE_PORT_TP_POINTER, 0x0101);
	}

	me = inst(ME_CLASS_EVTOCD, 1);
	attr(me, 1, EVTOCD_ASSOC_IPHOST);
	attr(me, 3, 0x8100);
	attr(me, 4, 0x8100);
	attr(me, 5, EVTOCD_DS_INVERSE);
	attr(me, 7, 1);
	vlan_row(me, 15, 4096, 15, 4096, 0, 0, 0, 15, 0, 0, 0, 7,
		 EVTOCD_TPID_8100);
}

/**
 * veip_gem_port - add a GEM port to the VEIP bridge 512
 * @port_me: the managed entity instance of the bridge port
 * @ctp: the instance of the GEM port network CTP and its interworking
 *       termination point
 * @gem_id: the GEM port ID
 * @tcont: the T-CONT
 * @forward_op: the forward operation of the VLAN tagging filter on the
 *              bridge port
 */
static void veip_gem_port(uint16_t port_me, uint16_t ctp, uint16_t gem_id,
			  uint16_t tcont, uint8_t forward_op)
{
	struct mib_inst *me;

	me = inst(ME_CLASS_GEM_CTP, ctp);
	attr(me, 1, gem_id);
	attr(me, 2, tcont);
	attr(me, 3, GEM_DIR_BIDIR);
	me = inst(ME_CLASS_GEM_IWTP, ctp);
	attr(me, 1, ctp);
	attr(me, 2, IWTP_OPTION_BRIDGE);
	me = inst(ME_CLASS_BRIDGE_PORT, port_me);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 512);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_GEM_IWTP);
	attr(me, BRIDGE_PORT_TP_POINTER, ctp);
	me = inst(ME_CLASS_VLAN_FILTER, port_me);
	attr(me, 2, forward_op);
}

/**
 * veip_mcast_fill - the VEIP bridge with a flood GEM port and multicast
 * @igmp_forward_op: the forward operation on the bridge port of GEM port
 *                   2310
 *
 * The bridge holds the VEIP port; GEM port 2306 on the first T-CONT; GEM
 * port 2310 on the second T-CONT; the multicast GEM port 4095.
 */
void veip_mcast_fill(uint8_t igmp_forward_op)
{
	struct mib_inst *me;

	mib_init(fx_mib);
	me = inst(ME_CLASS_TCONT, 0x8001);
	attr(me, 1, 1027);
	me = inst(ME_CLASS_TCONT, 0x8004);
	attr(me, 1, 1411);
	me = inst(ME_CLASS_VEIP, 0x0201);
	me = inst(ME_CLASS_BRIDGE, 512);
	me = inst(ME_CLASS_BRIDGE_PORT, 513);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 512);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_VEIP);
	attr(me, BRIDGE_PORT_TP_POINTER, 0x0201);
	veip_gem_port(2306, 1, 2306, 0x8001, 1);
	veip_gem_port(2310, 2, 2310, 0x8004, igmp_forward_op);

	me = inst(ME_CLASS_GEM_CTP, 3);
	attr(me, 1, 4095);
	attr(me, 3, GEM_DIR_DOWNSTREAM);
	me = inst(ME_CLASS_MCAST_GEM_IWTP, 3);
	attr(me, 1, 3);
	me = inst(ME_CLASS_BRIDGE_PORT, 4095);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 512);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_MCAST_IWTP);
	attr(me, BRIDGE_PORT_TP_POINTER, 3);
}

/**
 * mcast_both_fill - multicast on a UNI of an SFU bridge and on the VEIP
 * @shared: whether both bridges have the multicast GEM port 4000; without it
 *	    the VEIP bridge has the GEM port 4095
 *
 * Adds the bridge 512 to mcast_fill(). Its VEIP port 513 has the multicast
 * operations profile 9 without a list.
 */
void mcast_both_fill(bool shared)
{
	uint16_t iwtp = shared ? 4 : 12;
	struct mib_inst *me;

	mcast_fill();
	me = inst(ME_CLASS_TCONT, 0x8004);
	attr(me, 1, 1411);
	me = inst(ME_CLASS_VEIP, 0x0201);
	me = inst(ME_CLASS_BRIDGE, 512);
	me = inst(ME_CLASS_BRIDGE_PORT, 513);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 512);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_VEIP);
	attr(me, BRIDGE_PORT_TP_POINTER, 0x0201);
	veip_gem_port(2310, 10, 2310, 0x8004, 0);
	if (!shared) {
		me = inst(ME_CLASS_GEM_CTP, iwtp);
		attr(me, 1, 4095);
		attr(me, 3, GEM_DIR_DOWNSTREAM);
		me = inst(ME_CLASS_MCAST_GEM_IWTP, iwtp);
		attr(me, 1, iwtp);
	}
	me = inst(ME_CLASS_BRIDGE_PORT, 515);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 512);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_MCAST_IWTP);
	attr(me, BRIDGE_PORT_TP_POINTER, iwtp);
	inst(ME_CLASS_MCAST_OPS, 9);
	me = inst(ME_CLASS_MCAST_SUBSCR_CFG, 513);
	attr(me, MCAST_SUBSCR_PROFILE, 9);
}

/**
 * veip_mapper_port_add - an 802.1p mapper port on the VEIP bridge
 *
 * Adds to veip_mcast_fill() the mapper 9 on bridge port 3000, which comes
 * after the GEM ports of that bridge in MIB order. P-bits 0 to 3 go to GEM
 * port 2330 on the first T-CONT, P-bits 4 to 7 to GEM port 2331 on the
 * second; untagged frames take the default P-bit 5.
 */
void veip_mapper_port_add(void)
{
	struct mib_inst *me;
	unsigned int pbit;

	me = inst(ME_CLASS_GEM_CTP, 6);
	attr(me, 1, 2330);
	attr(me, 2, 0x8001);
	attr(me, 3, GEM_DIR_BIDIR);
	me = inst(ME_CLASS_GEM_CTP, 7);
	attr(me, 1, 2331);
	attr(me, 2, 0x8004);
	attr(me, 3, GEM_DIR_BIDIR);
	me = inst(ME_CLASS_GEM_IWTP, 6);
	attr(me, 1, 6);
	attr(me, 2, IWTP_OPTION_MAPPER);
	me = inst(ME_CLASS_GEM_IWTP, 7);
	attr(me, 1, 7);
	attr(me, 2, IWTP_OPTION_MAPPER);
	me = inst(ME_CLASS_MAPPER, 9);
	for (pbit = 0; pbit < 8; pbit++)
		attr(me, 2 + pbit, pbit < 4 ? 6 : 7);
	attr(me, 10, MAPPER_UNMARKED_DEFAULT_PBIT);
	attr(me, 12, 5);
	me = inst(ME_CLASS_BRIDGE_PORT, 3000);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 512);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_MAPPER);
	attr(me, BRIDGE_PORT_TP_POINTER, 9);
}

/**
 * mcast_fill - the SFU bridge with a multicast service
 *
 * The SFU bridge of sfu_fill() gets the multicast GEM port 4000 on the
 * bridge; a multicast operations profile; a subscriber config for the UNI
 * port with at most eight groups. The profile sets IGMPv3 with immediate
 * leave, the upstream tag, the downstream tag, a rate limit, the
 * robustness, the three query intervals and one dynamic access control
 * row.
 */
void mcast_fill(void)
{
	uint8_t ds_tci[3] = { MCAST_DS_REPLACE, 0, 0 };
	uint8_t acl[24] = { 0x40, 0x01 };
	struct mib_inst *me;

	sfu_fill();
	me = inst(ME_CLASS_GEM_CTP, 4);
	attr(me, 1, 4000);
	attr(me, 3, GEM_DIR_DOWNSTREAM);
	me = inst(ME_CLASS_MCAST_GEM_IWTP, 4);
	attr(me, 1, 4);
	me = inst(ME_CLASS_BRIDGE_PORT, 0x0103);
	attr(me, BRIDGE_PORT_BRIDGE_ID, 1);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_MCAST_IWTP);
	attr(me, BRIDGE_PORT_TP_POINTER, 4);

	me = inst(ME_CLASS_MCAST_OPS, 1);
	attr(me, MCAST_OPS_VERSION, MCAST_IGMP_V3);
	attr(me, MCAST_OPS_IMMEDIATE_LEAVE, 1);
	attr(me, MCAST_OPS_US_TCI, 5 << 13 | 300);
	attr(me, MCAST_OPS_US_TAG_CONTROL, MCAST_US_REPLACE);
	attr(me, MCAST_OPS_US_RATE, 10);
	attr(me, MCAST_OPS_ROBUSTNESS, 3);
	attr(me, MCAST_OPS_QUERY_INTERVAL, 60);
	attr(me, MCAST_OPS_QUERY_RESPONSE, 50);
	attr(me, MCAST_OPS_LAST_MEMBER, 20);
	omci_set_u16(ds_tci + 1, 4 << 13 | 400);
	mib_attr_set(me, MCAST_OPS_DS_TCI, ds_tci);
	mib_row_add(me, MCAST_OPS_DYNAMIC_ACL, acl, sizeof(acl));

	me = inst(ME_CLASS_MCAST_SUBSCR_CFG, 0x0101);
	attr(me, MCAST_SUBSCR_ME_TYPE, MCAST_SUBSCR_TYPE_BRIDGE_PORT);
	attr(me, MCAST_SUBSCR_PROFILE, 1);
	attr(me, MCAST_SUBSCR_MAX_GROUPS, 8);
}

/**
 * gem_ctp_split - make two one-way GEM port network CTPs of one
 * @first: the CTP, which keeps the other direction
 * @second: the new CTP, with the Port-ID and the T-CONT of @first
 * @second_dir: the direction of @second
 */
void gem_ctp_split(uint16_t first, uint16_t second, uint8_t second_dir)
{
	struct mib_inst *one = mib_inst_find(fx_mib, ME_CLASS_GEM_CTP, first);
	struct mib_inst *two = inst(ME_CLASS_GEM_CTP, second);

	attr(two, 1, mib_attr_uint(one, 1));
	attr(two, 2, mib_attr_uint(one, 2));
	attr(one, 3, GEM_DIR_BIDIR ^ second_dir);
	attr(two, 3, second_dir);
}

/**
 * gem_port_add - add a bridge port on a GEM port network CTP
 * @port: the bridge port instance
 * @bridge: the bridge
 * @ctp: the CTP, whose GEM interworking termination point has the same id
 */
void gem_port_add(uint16_t port, uint16_t bridge, uint16_t ctp)
{
	struct mib_inst *me = inst(ME_CLASS_GEM_IWTP, ctp);

	attr(me, 1, ctp);
	attr(me, 2, IWTP_OPTION_BRIDGE);
	me = inst(ME_CLASS_BRIDGE_PORT, port);
	attr(me, BRIDGE_PORT_BRIDGE_ID, bridge);
	attr(me, BRIDGE_PORT_TP_TYPE, BRIDGE_PORT_TP_GEM_IWTP);
	attr(me, BRIDGE_PORT_TP_POINTER, ctp);
}
