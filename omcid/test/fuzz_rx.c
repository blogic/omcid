// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#define main olt_sim_main
#include "olt_sim.c"
#undef main

#include <libubox/utils.h>

#define FUZZ_ROUNDS		200000
#define FUZZ_SEED		0x9e3779b97f4a7c15ull
#define FUZZ_REPORTS		3
#define FUZZ_DUMP_MAX		64
#define FUZZ_PDU_EXTRA		64
#define FUZZ_MT_DB		0x80

/**
 * enum fuzz_rule - a rule every PDU of the ONU must keep
 * @FUZZ_RULE_AR_DB: the ONU sets neither the AR nor the DB bit
 * @FUZZ_RULE_BASELINE: a baseline PDU has 44 bytes and a valid trailer
 * @FUZZ_RULE_EXTENDED: an extended PDU is as long as its header announces
 * @FUZZ_RULE_EXTENDED_EARLY: no extended notification before the OLT sent
 *			      an extended request
 * @FUZZ_RULE_DEVICE_ID: the device identifier is baseline or extended
 * @FUZZ_RULE_RESPONSE_HEADER: a response repeats the TCI, message type,
 *			       class and instance of its request
 * @FUZZ_RULE_ALARM_SEQ: alarm sequence numbers skip only after a drop
 * @FUZZ_RULE_AUTONOMOUS_TCI: a notification other than a test result
 *			      carries TCI 0
 * @FUZZ_RULE_MDS_MOVED: only a message type that changes the MIB moves
 *			 the MIB data sync counter
 * @FUZZ_RULE_MDS_KEPT: a Set that changed the MIB moved the counter
 * @FUZZ_RULE_RESPONSE_LAYOUT: an extended response carries at least the
 *			       result byte or the count of its layout
 * @FUZZ_RULE_COUNT: the number of rules
 */
enum fuzz_rule {
	FUZZ_RULE_AR_DB,
	FUZZ_RULE_BASELINE,
	FUZZ_RULE_EXTENDED,
	FUZZ_RULE_EXTENDED_EARLY,
	FUZZ_RULE_DEVICE_ID,
	FUZZ_RULE_RESPONSE_HEADER,
	FUZZ_RULE_ALARM_SEQ,
	FUZZ_RULE_AUTONOMOUS_TCI,
	FUZZ_RULE_MDS_MOVED,
	FUZZ_RULE_MDS_KEPT,
	FUZZ_RULE_RESPONSE_LAYOUT,
	FUZZ_RULE_COUNT,
};

/**
 * struct fuzz - the state of the fuzzer
 * @rng: the xorshift generator state
 * @violations: the number of PDUs that broke a rule
 * @count: the violations of each rule
 * @extended_seen: the OLT sent an extended request in this session
 * @alarm_seq: the sequence number of the last alarm
 * @dropped: the notifications the core dropped up to that alarm
 */
struct fuzz {
	uint64_t rng;
	unsigned long violations;
	unsigned long count[FUZZ_RULE_COUNT];
	bool extended_seen;
	int alarm_seq;
	uint64_t dropped;
};

static const char *const fuzz_rule_names[FUZZ_RULE_COUNT] = {
	[FUZZ_RULE_AR_DB] = "AR or DB bit set by the ONU",
	[FUZZ_RULE_BASELINE] = "baseline length or trailer",
	[FUZZ_RULE_EXTENDED] = "extended length",
	[FUZZ_RULE_EXTENDED_EARLY] =
		"extended notification before an extended request",
	[FUZZ_RULE_DEVICE_ID] = "bad device id",
	[FUZZ_RULE_RESPONSE_HEADER] = "response header differs from request",
	[FUZZ_RULE_ALARM_SEQ] = "alarm sequence",
	[FUZZ_RULE_AUTONOMOUS_TCI] = "autonomous TCI not 0",
	[FUZZ_RULE_MDS_MOVED] =
		"MIB data sync moved on a message type that keeps it",
	[FUZZ_RULE_MDS_KEPT] =
		"Set changed the MIB without a MIB data sync step",
	[FUZZ_RULE_RESPONSE_LAYOUT] =
		"extended response shorter than its layout",
};

static const uint8_t fuzz_mts[] = {
	4, 6, 8, 9, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
	26, 27, 28, 29, 0, 1, 31,
};

static struct fuzz fuzz = { .rng = FUZZ_SEED };

/**
 * fuzz_rand - the next number of the xorshift generator
 *
 * Return: 32 bits of the generator state.
 */
static uint32_t fuzz_rand(void)
{
	fuzz.rng ^= fuzz.rng << 13;
	fuzz.rng ^= fuzz.rng >> 7;
	fuzz.rng ^= fuzz.rng << 17;
	return fuzz.rng >> 11;
}

/**
 * fuzz_violation - record a PDU of the ONU that breaks a rule
 * @rule: the rule
 * @pdu: the PDU
 * @len: its length
 */
static void fuzz_violation(enum fuzz_rule rule, const uint8_t *pdu, size_t len)
{
	size_t i;

	fuzz.violations++;
	if (fuzz.count[rule]++ >= FUZZ_REPORTS)
		return;
	fprintf(stderr, "violation, %s:", fuzz_rule_names[rule]);
	for (i = 0; i < len && i < FUZZ_DUMP_MAX; i++)
		fprintf(stderr, " %02x", pdu[i]);
	fprintf(stderr, "\n");
}

/**
 * fuzz_inst_pick - a random instance of a class
 * @class_id: the class
 *
 * Return: the instance, or NULL when the class has none.
 */
static struct mib_inst *fuzz_inst_pick(uint16_t class_id)
{
	struct mib_inst *inst, *pick = NULL;
	unsigned int n = 0;

	mib_for_each_inst(&omcid.omci.mib, inst) {
		if (inst->class_id != class_id)
			continue;
		n++;
		if (fuzz_rand() % n == 0)
			pick = inst;
	}
	return pick;
}

/**
 * fuzz_alarm_check - check the sequence number of an alarm the ONU sent
 * @pdu: the alarm
 * @len: its length
 *
 * A number may skip only when the core dropped an alarm since the last
 * one (ITU-T G.988 clause A.1.4.1).
 */
static void fuzz_alarm_check(const uint8_t *pdu, size_t len)
{
	unsigned int seq = pdu[3] == OMCI_DEVID_BASELINE ? pdu[39] : pdu[38];
	int want = fuzz.alarm_seq == 255 ? 1 : fuzz.alarm_seq + 1;
	bool dropped = omcid.omci.stats.notify_dropped != fuzz.dropped;

	if (seq == 0 || ((int)seq != want && !dropped))
		fuzz_violation(FUZZ_RULE_ALARM_SEQ, pdu, len);
	fuzz.alarm_seq = seq;
	fuzz.dropped = omcid.omci.stats.notify_dropped;
}

/**
 * fuzz_extended_len - the PDU length an extended header announces
 * @pdu: the PDU, at least OMCI_EXTENDED_HEADER bytes
 *
 * Return: the header length plus the contents length field.
 */
static size_t fuzz_extended_len(const uint8_t *pdu)
{
	return (size_t)OMCI_EXTENDED_HEADER +
	       (omci_get_u16(pdu + 8) & OMCI_EXTENDED_LEN_MASK);
}

/**
 * fuzz_response_min - the shortest contents of an extended response
 * @mt: the message type
 *
 * Return: 0 for get all alarms next and MIB upload next, whose responses
 * may be empty (ITU-T G.988 clauses A.2.12 and A.2.16); 2 for get all
 * alarms and MIB upload, which carry a count (clauses A.2.10 and A.2.14);
 * 1, the result byte, for every other type.
 */
static size_t fuzz_response_min(uint8_t mt)
{
	switch (mt) {
	case OMCI_MT_GET_ALL_ALARMS_NEXT:
	case OMCI_MT_MIB_UPLOAD_NEXT:
		return 0;
	case OMCI_MT_GET_ALL_ALARMS:
	case OMCI_MT_MIB_UPLOAD:
		return 2;
	default:
		return 1;
	}
}

/**
 * fuzz_tx_refuse - the transport refuses one PDU in twenty
 *
 * Return: true when the PDU is refused.
 */
static bool fuzz_tx_refuse(void)
{
	return fuzz_rand() % 20 == 0;
}

/**
 * fuzz_baseline_valid - check the length and trailer of a baseline PDU
 * @sent: the PDU the ONU sent
 *
 * Return: true for 44 bytes ending in CPCS-UU 0, CPI 0 and length 0x0028
 * (ITU-T G.988 clause 11.2.7).
 */
static bool fuzz_baseline_valid(const struct sim_pdu *sent)
{
	const uint8_t *trailer = sent->data + OMCI_BASELINE_HEADER +
				 OMCI_BASELINE_CONTENTS;

	return sent->len == OMCI_BASELINE_LEN && !trailer[0] && !trailer[1] &&
	       omci_get_u16(trailer + 2) == OMCI_TRAILER_CPCS_SDU_LEN;
}

/**
 * fuzz_tx_check - check every PDU the ONU sent since a point in the ring
 * @req: the request that caused them, or NULL for a poll
 * @replayed: the core answered @req from its replay cache
 * @from: the ring position before the request
 */
static void fuzz_tx_check(const uint8_t *req, bool replayed, unsigned int from)
{
	unsigned int i;

	for (i = from; i != sim.tx_tail; i++) {
		struct sim_pdu *sent = &sim.tx[i % SIM_TX_MAX];
		const uint8_t *pdu = sent->data;
		uint8_t mt = pdu[2] & OMCI_MT_MASK;
		bool ak = pdu[2] & OMCI_MT_AK;

		if (pdu[2] & (OMCI_MT_AR | FUZZ_MT_DB))
			fuzz_violation(FUZZ_RULE_AR_DB, pdu, sent->len);
		if (pdu[3] == OMCI_DEVID_BASELINE) {
			if (!fuzz_baseline_valid(sent))
				fuzz_violation(FUZZ_RULE_BASELINE, pdu,
					       sent->len);
		} else if (pdu[3] == OMCI_DEVID_EXTENDED) {
			if (sent->len != fuzz_extended_len(pdu))
				fuzz_violation(FUZZ_RULE_EXTENDED, pdu,
					       sent->len);
			if (!ak && !fuzz.extended_seen)
				fuzz_violation(FUZZ_RULE_EXTENDED_EARLY, pdu,
					       sent->len);
			if (ak && fuzz_extended_len(pdu) <
				  OMCI_EXTENDED_HEADER + fuzz_response_min(mt))
				fuzz_violation(FUZZ_RULE_RESPONSE_LAYOUT, pdu,
					       sent->len);
		} else {
			fuzz_violation(FUZZ_RULE_DEVICE_ID, pdu, sent->len);
		}
		if (ak && req &&
		    (omci_get_u16(pdu) != omci_get_u16(req) ||
		     mt != (req[2] & OMCI_MT_MASK) || pdu[3] != req[3] ||
		     memcmp(pdu + 4, req + 4, 4)))
			fuzz_violation(FUZZ_RULE_RESPONSE_HEADER, pdu,
				       sent->len);
		if (!ak && mt == OMCI_MT_ALARM)
			fuzz_alarm_check(pdu, sent->len);
		if (!ak && mt != OMCI_MT_TEST_RESULT && omci_get_u16(pdu))
			fuzz_violation(FUZZ_RULE_AUTONOMOUS_TCI, pdu,
				       sent->len);
		if (ak && mt == OMCI_MT_GET_ALL_ALARMS && !replayed)
			fuzz.alarm_seq = 0;
	}
}

/**
 * fuzz_mds_moves - whether a message type may move the MIB data sync
 * @mt: the message type
 *
 * Return: true for the types of ITU-T G.988 Table 11.2.2-1 that increment
 * it; true for MIB reset, which sets it to 0.
 */
static bool fuzz_mds_moves(uint8_t mt)
{
	switch (mt) {
	case OMCI_MT_CREATE:
	case OMCI_MT_DELETE:
	case OMCI_MT_SET:
	case OMCI_MT_MIB_RESET:
	case OMCI_MT_START_SW_DOWNLOAD:
	case OMCI_MT_END_SW_DOWNLOAD:
	case OMCI_MT_ACTIVATE_IMAGE:
	case OMCI_MT_COMMIT_IMAGE:
	case OMCI_MT_SET_TABLE:
		return true;
	default:
		return false;
	}
}

/**
 * fuzz_pdu_build - fill a random request
 * @pdu: the buffer, OMCI_PDU_MAX + FUZZ_PDU_EXTRA bytes
 * @mt: the message type
 * @class_id: the class
 * @instance: the instance
 * @extended: build an extended PDU
 *
 * Return: the length to deliver, at most OMCI_PDU_MAX.
 */
static size_t fuzz_pdu_build(uint8_t *pdu, uint8_t mt, uint16_t class_id,
			     uint16_t instance, bool extended)
{
	const struct me_class *cls = me_class_find(class_id);
	size_t base = extended ? OMCI_EXTENDED_HEADER : OMCI_BASELINE_HEADER;
	size_t len, clen, i;
	uint16_t mask = 0;

	memset(pdu, 0, OMCI_PDU_MAX + FUZZ_PDU_EXTRA);
	omci_set_u16(pdu, fuzz_rand());
	pdu[2] = mt | (fuzz_rand() % 8 ? OMCI_MT_AR : 0) |
		 (fuzz_rand() % 50 ? 0 : OMCI_MT_AK);
	pdu[3] = extended ? OMCI_DEVID_EXTENDED : OMCI_DEVID_BASELINE;
	if (fuzz_rand() % 100 == 0)
		pdu[3] = fuzz_rand();
	omci_set_u16(pdu + 4, class_id);
	omci_set_u16(pdu + 6, instance);
	if (extended) {
		clen = fuzz_rand() % 4 ? fuzz_rand() % 64 : fuzz_rand() % 2048;
		if (fuzz_rand() % 16 == 0)
			clen = 0;
		for (i = 0; i < clen && base + i < OMCI_PDU_MAX; i++)
			pdu[base + i] = fuzz_rand();
		omci_set_u16(pdu + 8, clen | (fuzz_rand() % 20 ? 0 : 0xf800));
		len = base + clen;
		if (fuzz_rand() % 10 == 0)
			len = fuzz_rand() % (OMCI_PDU_MAX + 1);
	} else {
		for (i = base; i < base + OMCI_BASELINE_CONTENTS; i++)
			pdu[i] = fuzz_rand();
		len = fuzz_rand() % 10 ? OMCI_BASELINE_LEN :
					 OMCI_BASELINE_LEN_MIC;
		if (fuzz_rand() % 50 == 0)
			len = fuzz_rand() % 60;
	}
	if (len > OMCI_PDU_MAX)
		len = OMCI_PDU_MAX;
	if (fuzz_rand() % 2 || !cls || !cls->n_attrs)
		return len;

	mask = ME_ATTR_MASK(1 + fuzz_rand() % cls->n_attrs);
	if (fuzz_rand() % 2)
		mask |= ME_ATTR_MASK(1 + fuzz_rand() % cls->n_attrs);
	omci_set_u16(pdu + base, mask);
	if (mt == OMCI_MT_GET_NEXT)
		omci_set_u16(pdu + base + 2, fuzz_rand() % 4);
	if (mt == OMCI_MT_GET_ALL_ALARMS_NEXT || mt == OMCI_MT_MIB_UPLOAD_NEXT)
		omci_set_u16(pdu + base, fuzz_rand() % 16);
	if (mt == OMCI_MT_GET_ALL_ALARMS)
		pdu[base] = fuzz_rand() % 2;
	return len;
}

/**
 * fuzz_poll - advance the clock, run the timers and check what they sent
 */
static void fuzz_poll(void)
{
	unsigned int from = sim.tx_tail;

	sim.now += fuzz_rand() % 120000;
	omci_poll(&omcid.omci);
	fuzz_tx_check(NULL, false, from);
}

/**
 * fuzz_one - deliver one random PDU, a poll or a new session
 */
static void fuzz_one(void)
{
	uint8_t pdu[OMCI_PDU_MAX + FUZZ_PDU_EXTRA];
	uint8_t *blob = NULL, mt, mds;
	const struct me_class *cls;
	struct mib_inst *inst;
	uint16_t class_id, instance;
	uint64_t duplicates;
	bool extended = fuzz_rand() % 3 == 0;
	uint32_t roll = fuzz_rand() % 100;
	unsigned int from;
	size_t len;

	if (roll < 2) {
		fuzz_poll();
		return;
	}
	if (roll < 3) {
		omci_omcc_set(&omcid.omci, false);
		omci_omcc_set(&omcid.omci, true);
		fuzz.extended_seen = false;
		return;
	}

	cls = &me_classes[fuzz_rand() % me_class_count];
	class_id = fuzz_rand() % 20 ? cls->id : fuzz_rand();
	mt = fuzz_mts[fuzz_rand() % ARRAY_SIZE(fuzz_mts)];
	if (mt == OMCI_MT_MIB_RESET && fuzz_rand() % 8)
		mt = OMCI_MT_GET;
	inst = fuzz_inst_pick(class_id);
	if (inst && fuzz_rand() % 4)
		instance = inst->instance;
	else
		instance = fuzz_rand() % 2 ? fuzz_rand() % 4 : fuzz_rand();
	if (mt >= OMCI_MT_GET_ALL_ALARMS && mt <= OMCI_MT_MIB_RESET) {
		class_id = fuzz_rand() % 10 ? ME_CLASS_ONU_DATA : class_id;
		instance = fuzz_rand() % 10 ? 0 : instance;
	}
	len = fuzz_pdu_build(pdu, mt, class_id, instance, extended);

	inst = mib_inst_find(&omcid.omci.mib, class_id, instance);
	if (inst && mt == OMCI_MT_SET) {
		blob = malloc(inst->cls->blob_size + 1);
		if (blob)
			memcpy(blob, inst->blob, inst->cls->blob_size);
	}
	mds = mib_mds_get(&omcid.omci.mib);
	if (len >= OMCI_EXTENDED_HEADER && pdu[3] == OMCI_DEVID_EXTENDED &&
	    !(pdu[2] & OMCI_MT_AK) && len >= fuzz_extended_len(pdu))
		fuzz.extended_seen = true;

	from = sim.tx_tail;
	duplicates = omcid.omci.stats.duplicates;
	omci_rx(&omcid.omci, pdu, len);
	fuzz_tx_check(pdu, omcid.omci.stats.duplicates != duplicates, from);

	if (!fuzz_mds_moves(mt) && mib_mds_get(&omcid.omci.mib) != mds)
		fuzz_violation(FUZZ_RULE_MDS_MOVED, pdu, len);
	if (!blob)
		return;
	inst = mib_inst_find(&omcid.omci.mib, class_id, instance);
	if (inst && class_id != ME_CLASS_ONU_DATA &&
	    memcmp(blob, inst->blob, inst->cls->blob_size) &&
	    mib_mds_get(&omcid.omci.mib) == mds)
		fuzz_violation(FUZZ_RULE_MDS_KEPT, pdu, len);
	free(blob);
}

/**
 * main - feed random PDUs to omci_rx() and check every answer
 * @argc: the argument count
 * @argv: optional round count and seed
 *
 * The seed is fixed, so that a failure repeats.
 *
 * Return: 0 when no rule was broken, 1 otherwise, 2 when the core did not
 * start.
 */
int main(int argc, char **argv)
{
	unsigned long rounds = FUZZ_ROUNDS, i;

	if (argc > 1)
		rounds = strtoul(argv[1], NULL, 0);
	if (argc > 2)
		fuzz.rng = strtoull(argv[2], NULL, 0);

	sim.now = 1000000;
	sim.tx_refuse = fuzz_tx_refuse;
	sim_config(&omcid.cfg);
	omcid.sysfs_net = SIM_SYSFS_NET;
	if (omci_init(&omcid.omci, &sim_ops, &omcid))
		return 2;
	omcid_hooks_register(&omcid);
	omcid.omcc_open = true;
	omci_omcc_set(&omcid.omci, true);

	for (i = 0; i < rounds; i++)
		fuzz_one();

	for (i = 0; i < FUZZ_RULE_COUNT; i++) {
		if (fuzz.count[i])
			printf("%-56s %lu\n", fuzz_rule_names[i],
			       fuzz.count[i]);
	}
	printf("fuzz-rx: %lu rounds, %lu violations, %u instances at the end\n",
	       rounds, fuzz.violations, omcid.omci.mib.count);
	omci_free(&omcid.omci);
	free(sim.image);
	return fuzz.violations ? 1 : 0;
}
