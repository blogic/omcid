// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <string.h>

#include <libubox/utils.h>

#include "model/model.h"
#include "seed.h"

#define SEED_ANI_G_OPTICAL_LEVEL	10
#define SEED_ANI_G_TRANSMIT_LEVEL	14
#define SEED_LEVEL_UNREAD		0x8000
#define SEED_ONU_G_TC_OPTIONS		13
#define TC_OPTION_PON_ID		0x0001

/**
 * seed_inst - create an ONU-created instance
 * @omci: the core
 * @class_id: the class
 * @instance: the instance
 *
 * Return: the instance, or NULL when the class is unknown or the create
 * failed.
 */
static struct mib_inst *seed_inst(struct omci *omci, uint16_t class_id,
				  uint16_t instance)
{
	const struct me_class *cls = me_class_find(class_id);

	if (!cls)
		return NULL;
	return mib_inst_create(&omci->mib, cls, instance, ME_CREATED_BY_ONU);
}

/**
 * attr_find - the value of an attribute of an instance
 * @inst: the instance, or NULL
 * @attr_num: the attribute
 * @size: the size of the attribute, written when it is found
 *
 * Return: the value, or NULL when @inst is NULL or has no such attribute.
 */
static uint8_t *attr_find(struct mib_inst *inst, unsigned int attr_num,
			  uint16_t *size)
{
	const struct me_attr *attr;
	uint8_t *value;

	if (!inst)
		return NULL;
	attr = me_class_attr(inst->cls, attr_num);
	value = mib_attr_ptr(inst, attr_num);
	if (!attr || !value)
		return NULL;
	*size = attr->size;
	return value;
}

/**
 * attr_text - write a text attribute padded with zeros
 * @inst: the instance, or NULL
 * @attr_num: the attribute
 * @text: the text, cut at the size of the attribute
 *
 * A text as long as the attribute has no terminating zero.
 */
static void attr_text(struct mib_inst *inst, unsigned int attr_num,
		      const char *text)
{
	uint16_t size;
	uint8_t *value = attr_find(inst, attr_num, &size);

	if (!value)
		return;
	memset(value, 0, size);
	strncpy((char *)value, text, size);
}

/**
 * attr_text_spaces - write a text attribute padded with spaces
 * @inst: the instance, or NULL
 * @attr_num: the attribute
 * @text: the text; an empty text leaves the attribute all spaces
 */
static void attr_text_spaces(struct mib_inst *inst, unsigned int attr_num,
			     const char *text)
{
	uint16_t size;
	uint8_t *value = attr_find(inst, attr_num, &size);

	if (!value)
		return;
	memset(value, ' ', size);
	memcpy(value, text, strnlen(text, size));
}

/**
 * attr_bytes - write an attribute from a buffer
 * @inst: the instance, or NULL
 * @attr_num: the attribute
 * @data: the bytes
 * @len: the length of @data; the rest of the attribute is zero
 */
static void attr_bytes(struct mib_inst *inst, unsigned int attr_num,
		       const void *data, size_t len)
{
	uint16_t size;
	uint8_t *value = attr_find(inst, attr_num, &size);

	if (!value)
		return;
	memset(value, 0, size);
	memcpy(value, data, len < size ? len : size);
}

/**
 * attr_uint - write a numeric attribute
 * @inst: the instance, or NULL
 * @attr_num: the attribute
 * @value: the value
 */
static void attr_uint(struct mib_inst *inst, unsigned int attr_num,
		      uint64_t value)
{
	if (inst)
		mib_attr_uint_set(inst, attr_num, value);
}

/**
 * seed_cardholder - create a cardholder and its circuit pack
 * @omci: the core
 * @cfg: the board profile
 * @slot: the slot
 * @type: the circuit pack type of ITU-T G.988 Table 9.1.5-1
 * @ports: the number of ports of the circuit pack
 * @caps: what the PON device reported
 *
 * The expected port count is 0 and the expected equipment id is all
 * spaces until the OLT provisions them; the actual equipment id of the
 * cardholder and the equipment id of the circuit pack are the board's,
 * padded with spaces, or all spaces when it is not known (clauses 9.1.5
 * and 9.1.6).
 */
static void seed_cardholder(struct omci *omci, const struct omcid_config *cfg,
			    uint8_t slot, uint8_t type, unsigned int ports,
			    const struct seed_caps *caps)
{
	struct mib_inst *holder = seed_inst(omci, ME_CLASS_CARDHOLDER,
					    SEED_CARDHOLDER(slot));
	struct mib_inst *pack = seed_inst(omci, ME_CLASS_CIRCUIT_PACK,
					  SEED_CARDHOLDER(slot));

	attr_uint(holder, 1, type);
	attr_uint(holder, 2, type);
	attr_uint(holder, 3, 0);
	attr_text_spaces(holder, 4, "");
	attr_text_spaces(holder, 5, cfg->equipment_id);

	attr_uint(pack, 1, type);
	attr_uint(pack, 2, ports);
	attr_bytes(pack, 3, cfg->serial, PON_SERIAL_LEN);
	attr_text(pack, 4, cfg->version);
	attr_bytes(pack, 5, cfg->serial, 4);
	attr_text_spaces(pack, 9, cfg->equipment_id);
	if (slot == SEED_SLOT_PON)
		attr_uint(pack, 11, caps->max_tconts);
}

/**
 * seed_queue - create a priority queue
 * @omci: the core
 * @instance: the instance
 * @related_port: the port or T-CONT the queue belongs to
 * @priority: the priority of the queue on @related_port
 * @scheduler: the traffic scheduler pointer, 0 for none
 */
static void seed_queue(struct omci *omci, uint16_t instance,
		       uint16_t related_port, uint16_t priority,
		       uint16_t scheduler)
{
	struct mib_inst *queue = seed_inst(omci, ME_CLASS_PRIORITY_QUEUE,
					   instance);
	uint8_t related[4];

	omci_set_u16(related, related_port);
	omci_set_u16(related + 2, priority);
	attr_uint(queue, 1, 0);
	attr_uint(queue, 2, 512);
	attr_uint(queue, 3, 512);
	attr_bytes(queue, 6, related, 4);
	attr_uint(queue, 7, scheduler);
	attr_uint(queue, 8, 1);
	attr_uint(queue, 9, 0);
	attr_uint(queue, 10, 0);
}

/**
 * pon_pack_type - the circuit pack type of the PON interface
 * @mode: the mode the PON device reported
 *
 * Return: the type of ITU-T G.988 Table 9.1.5-1.
 */
static uint8_t pon_pack_type(uint32_t mode)
{
	switch (mode) {
	case 0:
		return CIRCUIT_PACK_TYPE_GPON;
	case 1:
		return CIRCUIT_PACK_TYPE_XG_PON;
	case 2:
		return CIRCUIT_PACK_TYPE_XGS_PON;
	case 3:
		return CIRCUIT_PACK_TYPE_TWDM10G10;
	default:
		return CIRCUIT_PACK_TYPE_MULTI_PON;
	}
}

/**
 * seed_security - create the enhanced security control where it is served
 * @omci: the core
 */
static void seed_security(struct omci *omci)
{
	const struct me_class *cls = me_class_find(ME_CLASS_ENHANCED_SECURITY);
	struct mib_inst *inst;

	if (!omci_class_served(omci, cls))
		return;
	inst = seed_inst(omci, ME_CLASS_ENHANCED_SECURITY, 0);
	attr_uint(inst, SECURITY_KEY_LENGTH, SECURITY_KEY_BITS);
}

/**
 * seed_pon - create the ANI-G, the T-CONTs and their queues
 * @omci: the core
 * @cfg: the board profile
 * @caps: what the PON device reported
 *
 * Each T-CONT gets a traffic scheduler and SEED_QUEUES_PER_PORT upstream
 * priority queues. The T-CONT is strict priority and its scheduler WRR,
 * the opposite policies of ITU-T G.988 Appendix II.3.3.1; a queue starts
 * with a null scheduler pointer (clause 9.2.10), so it is served strict by
 * the policy of its T-CONT until the OLT points it at the scheduler. The
 * vendor stacks seed the same shape. The two optical levels of the ANI-G
 * start at 0x8000, the lowest level they can code (-65.536 dBm), until the
 * optical module is read.
 */
static void seed_pon(struct omci *omci, const struct omcid_config *cfg,
		     const struct seed_caps *caps)
{
	struct mib_inst *ani = seed_inst(omci, ME_CLASS_ANI_G, SEED_ANI_G);
	unsigned int i, j;

	attr_uint(ani, 1, 1);
	attr_uint(ani, 2, caps->max_tconts);
	attr_uint(ani, 3, 48);
	attr_uint(ani, 6, 5);
	attr_uint(ani, 7, 9);
	attr_uint(ani, SEED_ANI_G_OPTICAL_LEVEL, SEED_LEVEL_UNREAD);
	attr_uint(ani, 11, 0xff);
	attr_uint(ani, 12, 0xff);
	attr_uint(ani, SEED_ANI_G_TRANSMIT_LEVEL, SEED_LEVEL_UNREAD);
	attr_uint(ani, 15, 0x81);
	attr_uint(ani, 16, 0x81);

	for (i = 0; i < caps->max_tconts; i++) {
		struct mib_inst *tcont = seed_inst(omci, ME_CLASS_TCONT,
						   SEED_TCONT(i));
		struct mib_inst *sched =
			seed_inst(omci, ME_CLASS_TRAFFIC_SCHEDULER,
				  SEED_SCHEDULER(i));

		attr_uint(tcont, 1, 0xffff);
		attr_uint(tcont, 2, 1);
		attr_uint(tcont, 3, SCHED_POLICY_STRICT);

		attr_uint(sched, 1, SEED_TCONT(i));
		attr_uint(sched, 2, 0);
		attr_uint(sched, 3, SCHED_POLICY_WRR);
		attr_uint(sched, 4, 0);

		for (j = 0; j < SEED_QUEUES_PER_PORT; j++)
			seed_queue(omci, SEED_QUEUE_US(i, j), SEED_TCONT(i), j,
				   0);
	}
}

/**
 * seed_uni - create the Ethernet UNIs with their UNI-G and queues
 * @omci: the core
 * @cfg: the board profile
 */
static void seed_uni(struct omci *omci, const struct omcid_config *cfg)
{
	unsigned int i, j;

	for (i = 0; i < cfg->n_uni; i++) {
		struct mib_inst *uni = seed_inst(omci, ME_CLASS_PPTP_ETH_UNI,
						 seed_uni_instance(i));
		struct mib_inst *unig = seed_inst(omci, ME_CLASS_UNI_G,
						  seed_uni_instance(i));

		attr_uint(uni, 1, 0);
		attr_uint(uni, 3, 0);
		attr_uint(uni, 5, 0);
		attr_uint(uni, 8, 1518);
		attr_uint(unig, 1, 0);
		attr_uint(unig, 2, 0);
		for (j = 0; j < SEED_QUEUES_PER_PORT; j++)
			seed_queue(omci, SEED_QUEUE_DS(i + 1, j),
				   seed_uni_instance(i), j, 0);
	}
}

/**
 * seed_veip - create the VEIP with its UNI-G and queues when the board has
 *	       one
 * @omci: the core
 * @cfg: the board profile
 *
 * The UNI-G of the VEIP has the id of the VEIP (ITU-T G.988 clause 9.12.1,
 * Appendix II.2 item 6).
 */
static void seed_veip(struct omci *omci, const struct omcid_config *cfg)
{
	struct mib_inst *veip, *unig;
	unsigned int i;

	if (!cfg->veip)
		return;
	veip = seed_inst(omci, ME_CLASS_VEIP, SEED_VEIP);
	attr_uint(veip, 1, 0);
	attr_uint(veip, 2, 0);
	attr_text(veip, 3, cfg->veip_device);
	attr_uint(veip, 5, 0xffff);
	unig = seed_inst(omci, ME_CLASS_UNI_G, SEED_VEIP);
	attr_uint(unig, 1, 0);
	attr_uint(unig, 2, 0);
	for (i = 0; i < SEED_QUEUES_PER_PORT; i++)
		seed_queue(omci, SEED_QUEUE_DS(0, i), SEED_VEIP, i, 0);
}

/**
 * seed_iphosts - create the IP hosts of the board profile
 * @omci: the core
 * @cfg: the board profile
 */
static void seed_iphosts(struct omci *omci, const struct omcid_config *cfg)
{
	unsigned int i;

	for (i = 0; i < cfg->n_iphost; i++) {
		struct mib_inst *host = seed_inst(omci, ME_CLASS_IP_HOST,
						  i + 1);

		attr_uint(host, 1, 0);
		if (cfg->iphost[i].mac_set)
			attr_bytes(host, 2, cfg->iphost[i].mac, 6);
	}
}

/**
 * seed_omci_me - create the OMCI entity with its two tables
 * @omci: the core
 *
 * The ME type table lists the classes the ONU serves over its TC layer
 * that ITU-T G.988 defines (clause 9.12.8).
 */
static void seed_omci_me(struct omci *omci)
{
	struct mib_inst *inst = seed_inst(omci, ME_CLASS_OMCI, 0);
	uint32_t served = 0;
	unsigned int i;
	uint8_t mt;

	if (!inst)
		return;
	for (i = 0; i < me_class_count; i++) {
		uint8_t id[2];

		if (!omci_class_served(omci, &me_classes[i]))
			continue;
		served |= me_classes[i].actions |
			  me_classes[i].optional_actions;
		omci_set_u16(id, me_classes[i].id);
		mib_row_add(inst, 1, id, 2);
	}
	for (mt = 0; mt <= OMCI_MT_MASK; mt++) {
		if (mt == OMCI_MT_ALARM || mt == OMCI_MT_AVC ||
		    mt == OMCI_MT_TEST_RESULT || (served & omci_mt_action(mt)))
			mib_row_add(inst, 2, &mt, 1);
	}
}

static uint32_t gem_ports_max(const struct seed_caps *caps)
{
	return caps->max_gems < MODEL_GEM_MAX ? caps->max_gems : MODEL_GEM_MAX;
}

static enum omci_tc_layer tc_layer_get(uint32_t mode)
{
	switch (mode) {
	case PON_MODE_GPON:
		return OMCI_TC_LAYER_G984;
	case PON_MODE_XG_PON:
		return OMCI_TC_LAYER_XG_PON;
	default:
		return OMCI_TC_LAYER_G987;
	}
}

/**
 * seed_mib - create the ONU-created managed entities
 * @omci: the core, with an empty MIB
 * @cfg: the board profile
 * @caps: what the PON device reported
 *
 * The ONU-created part of the MIB is the equipment model of ITU-T G.988
 * clause I.2.1, built from the board profile and the capabilities of the
 * PON device. Instance numbering follows the slot plan of the design: virtual
 * cardholders 0x0101 (Ethernet), 0x0102 (VEIP) and 0x0180 (PON), ANI-G
 * 0x8001, T-CONTs 0x80BB, upstream queues 0x8000 onwards, downstream
 * queues per port from 0. The mode of the PON device sets the TC layer of
 * the core: a G-PON device runs over ITU-T G.984.3 and its MIB leaves out
 * the classes of the other TC layers (omci_class_served()). Its ONU-G reports
 * the PON-ID maintenance of G.984.3 Annex C (clause 9.1.1).
 */
void seed_mib(struct omci *omci, const struct omcid_config *cfg,
	      const struct seed_caps *caps)
{
	struct mib_inst *inst;
	uint8_t connectivity[2] = { 0x00, 0x7f };
	uint8_t flexibility[2] = { 0x00, 0x00 };

	omci->tc_layer = tc_layer_get(caps->mode);
	seed_inst(omci, ME_CLASS_ONU_DATA, 0);

	inst = seed_inst(omci, ME_CLASS_ONU_G, 0);
	attr_bytes(inst, 1, cfg->serial, 4);
	attr_text(inst, 2, cfg->version);
	attr_bytes(inst, 3, cfg->serial, PON_SERIAL_LEN);
	attr_uint(inst, 4, 2);
	attr_uint(inst, 6, 0);
	attr_uint(inst, 7, 0);
	attr_uint(inst, 8, 0);
	attr_text(inst, 10, cfg->loid);
	attr_text(inst, 11, cfg->loid_password);
	attr_uint(inst, 12, 0);
	if (omci->tc_layer == OMCI_TC_LAYER_G984)
		attr_uint(inst, SEED_ONU_G_TC_OPTIONS, TC_OPTION_PON_ID);

	inst = seed_inst(omci, ME_CLASS_ONU2_G, 0);
	attr_text(inst, 1, cfg->equipment_id);
	attr_uint(inst, 2, caps->omcc_version);
	attr_uint(inst, 4, 1);
	attr_uint(inst, 5, 1);
	attr_uint(inst, 6, caps->max_tconts * SEED_QUEUES_PER_PORT);
	attr_uint(inst, 7, caps->max_tconts);
	attr_uint(inst, 8, 1);
	attr_uint(inst, 9, gem_ports_max(caps));
	attr_bytes(inst, 11, connectivity, 2);
	attr_uint(inst, 12, 0);
	attr_bytes(inst, 13, flexibility, 2);
	attr_uint(inst, 14, 1);

	inst = seed_inst(omci, ME_CLASS_ONU3_G, 0);
	attr_uint(inst, 10, 0);

	inst = seed_inst(omci, ME_CLASS_SOFTWARE_IMAGE, 0);
	attr_text(inst, 1, cfg->version);
	attr_uint(inst, 2, 1);
	attr_uint(inst, 3, 1);
	attr_uint(inst, 4, 1);
	inst = seed_inst(omci, ME_CLASS_SOFTWARE_IMAGE, 1);
	attr_uint(inst, 2, 0);
	attr_uint(inst, 3, 0);
	attr_uint(inst, 4, 0);

	inst = seed_inst(omci, ME_CLASS_OLT_G, 0);
	attr_text_spaces(inst, 1, "");
	attr_text_spaces(inst, 2, "");
	attr_text(inst, 3, "0");

	seed_security(omci);

	inst = seed_inst(omci, ME_CLASS_ONU_MANUFACTURING, 0);
	attr_text(inst, 1, cfg->manufacturer);
	attr_text(inst, 4, cfg->model);
	attr_text(inst, 7, cfg->version);

	seed_cardholder(omci, cfg, SEED_SLOT_PON, pon_pack_type(caps->mode), 1,
			caps);
	if (cfg->n_uni)
		seed_cardholder(omci, cfg, SEED_SLOT_ETH,
				CIRCUIT_PACK_TYPE_10_100_1000, cfg->n_uni,
				caps);
	if (cfg->veip)
		seed_cardholder(omci, cfg, SEED_SLOT_VEIP,
				CIRCUIT_PACK_TYPE_VEIP, 1, caps);

	seed_pon(omci, cfg, caps);
	seed_uni(omci, cfg);
	seed_veip(omci, cfg);
	seed_iphosts(omci, cfg);
	seed_omci_me(omci);
}
