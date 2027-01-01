// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: test-core
 *
 * The protocol core against a mock OLT: message layouts pinned from
 * ITU-T G.988 Annex A, the MIB data sync rules of clause I.1.2.2 and the
 * protocol entities of clause B.2.2.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <libubox/utils.h>

#include "model/model.h"
#include "omci/omci.h"
#include "omci/tables.h"
#include "seed.h"
#include "test/fake_backend.h"
#include "test.h"

#define TX_MAX	16

#define T_SPACES	"                    "
#define T_OLT_G_VERSION	"0\0\0\0\0\0\0\0\0\0\0\0\0"
#define T_IMAGE_VERSION	"r12345-abcdef0123"
#define T_ZEROS		"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"

#define GEM_PM_COUNTERS		0x3e00
#define GEM_PM_KEPT		0x2c00
#define GEM_PM_ABSENT_MANDATORY	0x1000
#define GEM_PM_ABSENT_OPTIONAL	0x0200

#define PM_NULL_POINTER		0xffff
#define PM_PARENT_INSTANCE	0x0101
#define PM_GET_FIRST_COUNTER	0x2000

/**
 * struct mock - the platform of the core under test
 * @now: the clock in milliseconds
 * @tx: the PDUs the core sent since the last tx_clear()
 * @tx_len: the length of each PDU of @tx
 * @tx_high: each PDU of @tx went out with high priority
 * @tx_count: the number of PDUs in @tx
 * @changed: the calls of the MIB change callback
 * @resets: the calls of the MIB reset callback
 * @reboots: the calls of the reboot callback
 * @reboot_tx: @tx_count at the last reboot
 * @tx_full: refuse every PDU, as a full transmit queue does
 * @gem_counters: the counters the PM source returns, by attribute number
 * @gem_absent: the mask of the counters the PM source cannot read
 * @gem_source: the PM source serves ME 341, ME 334 and ME 425
 * @sampling: a PM sample runs
 * @sample_begins: the samples begun
 * @sample_ends: the samples ended
 * @sample_reads: the counter reads during a sample
 * @pm_reads: every counter read
 * @image: the downloaded software image
 * @image_size: the size start software download announced
 * @image_written: the end of the last part written
 * @image_begins: the calls of the image_begin callback
 * @image_verifies: the calls of the image_verify callback
 * @image_discards: the calls of the image_discard callback
 */
struct mock {
	uint64_t now;
	uint8_t tx[TX_MAX][OMCI_PDU_MAX];
	size_t tx_len[TX_MAX];
	bool tx_high[TX_MAX];
	unsigned int tx_count;
	unsigned int changed;
	unsigned int resets;
	unsigned int reboots;
	unsigned int reboot_tx;
	bool tx_full;
	uint64_t gem_counters[8];
	uint16_t gem_absent;
	bool gem_source;
	bool sampling;
	unsigned int sample_begins;
	unsigned int sample_ends;
	unsigned int sample_reads;
	unsigned int pm_reads;
	uint8_t image[4096];
	uint32_t image_size;
	uint32_t image_written;
	unsigned int image_begins;
	unsigned int image_verifies;
	unsigned int image_discards;
};

static struct mock mock;
static struct omci omci;
static bool calloc_fail;
static struct omcid_config seed_cfg;

static const struct seed_caps seed_caps = {
	.max_tconts = 4,
	.max_gems = 32,
	.mode = 2,
	.omcc_version = OMCC_VERSION_BASELINE,
};

#define WIDE_CLASS		65000
#define WIDE_NARROW_LEN		10
#define WIDE_WIDE_LEN		(OMCI_UPLOAD_VALUES_BASELINE + 4)
#define WIDE_ATTR_FLAGS		(ME_ATTR_SUPPORTED | ME_ATTR_UPLOAD)
#define T_CLASS_TCP_UDP_CONFIG	136
#define T_CLASS_ONU_POWER_MGMT	336

static const struct me_attr wide_attrs[] = {
	{ .name = "before", .size = WIDE_NARROW_LEN, .offset = 0, .n = 1,
	  .access = ME_ACCESS_R, .flags = WIDE_ATTR_FLAGS },
	{ .name = "wide", .size = WIDE_WIDE_LEN, .offset = WIDE_NARROW_LEN,
	  .n = 2, .access = ME_ACCESS_R, .flags = WIDE_ATTR_FLAGS },
	{ .name = "after", .size = WIDE_NARROW_LEN,
	  .offset = WIDE_NARROW_LEN + WIDE_WIDE_LEN, .n = 3,
	  .access = ME_ACCESS_R, .flags = WIDE_ATTR_FLAGS },
};

static const struct me_class wide_class = {
	.name = "wide attribute",
	.attrs = wide_attrs,
	.id = WIDE_CLASS,
	.blob_size = 2 * WIDE_NARROW_LEN + WIDE_WIDE_LEN,
	.n_attrs = 3,
	.flags = ME_CLASS_UPLOAD | ME_CLASS_SUPPORTED,
};

/**
 * mock_now - the clock of the core
 * @omci: the core
 *
 * Return: the mock time in milliseconds.
 */
static uint64_t mock_now(struct omci *omci)
{
	struct mock *state = omci->priv;

	return state->now;
}

/**
 * mock_tx - keep a PDU the core sends
 * @omci: the core
 * @pdu: the PDU
 * @len: its length
 * @high: the PDU goes out with high priority
 *
 * Return: 0, or -1 when the mock is full or refuses every PDU.
 */
static int mock_tx(struct omci *omci, const uint8_t *pdu, size_t len, bool high)
{
	struct mock *state = omci->priv;

	if (state->tx_full || state->tx_count >= TX_MAX)
		return -1;
	memcpy(state->tx[state->tx_count], pdu, len);
	state->tx_len[state->tx_count] = len;
	state->tx_high[state->tx_count] = high;
	state->tx_count++;
	return 0;
}

/**
 * seed_inst - create an instance as the ONU does
 * @omci: the core
 * @class_id: the class, nothing is created when it is unknown
 * @instance: the instance
 */
static void seed_inst(struct omci *omci, uint16_t class_id, uint16_t instance)
{
	const struct me_class *cls = me_class_find(class_id);

	if (cls)
		mib_inst_create(&omci->mib, cls, instance, ME_CREATED_BY_ONU);
}

/**
 * mock_seed - seed the small MIB of the mock
 * @omci: the core
 *
 * ONU data, ONU-G, ONU2-G, ANI-G, two T-CONTs and two software images;
 * image 0 is committed, active and valid.
 */
static void mock_seed(struct omci *omci)
{
	struct mib_inst *onu, *image;

	seed_inst(omci, ME_CLASS_ONU_DATA, 0);
	seed_inst(omci, ME_CLASS_ONU_G, 0);
	seed_inst(omci, ME_CLASS_ONU2_G, 0);
	seed_inst(omci, ME_CLASS_ANI_G, 0x8001);
	seed_inst(omci, 262, 0x8000);
	seed_inst(omci, 262, 0x8001);
	seed_inst(omci, ME_CLASS_SOFTWARE_IMAGE, 0);
	seed_inst(omci, ME_CLASS_SOFTWARE_IMAGE, 1);
	onu = mib_inst_find(&omci->mib, ME_CLASS_ONU_G, 0);
	if (onu)
		memcpy(mib_attr_ptr(onu, 3), "ABCD\x12\x34\x56\x78", 8);
	image = mib_inst_find(&omci->mib, ME_CLASS_SOFTWARE_IMAGE, 0);
	if (image) {
		mib_attr_uint_set(image, SW_IMAGE_COMMITTED, 1);
		mib_attr_uint_set(image, SW_IMAGE_ACTIVE, 1);
		mib_attr_uint_set(image, SW_IMAGE_VALID, 1);
	}
}

/**
 * mock_changed - count a change of the MIB
 * @omci: the core
 */
static void mock_changed(struct omci *omci)
{
	struct mock *state = omci->priv;

	state->changed++;
}

/**
 * mock_reset - count a MIB reset
 * @omci: the core
 */
static void mock_reset(struct omci *omci)
{
	struct mock *state = omci->priv;

	state->resets++;
}

/**
 * mock_reboot - count a reboot and the PDUs sent before it
 * @omci: the core
 */
static void mock_reboot(struct omci *omci)
{
	struct mock *state = omci->priv;

	state->reboots++;
	state->reboot_tx = state->tx_count;
}

/**
 * mock_pm_served - whether the mock PM source serves a class
 * @class_id: the PM class
 *
 * Return: true for ME 341, ME 334 and ME 425.
 */
static bool mock_pm_served(uint16_t class_id)
{
	return class_id == 341 || class_id == 334 || class_id == 425;
}

/**
 * mock_pm_read - the counters of a GEM port PM instance
 * @omci: the core
 * @inst: the PM instance
 * @counters: filled by attribute number
 *
 * Every call is counted, whether it has a source or not.
 *
 * Return: the mask of absent counters, or -1 without a source.
 */
static int mock_pm_read(struct omci *omci, struct mib_inst *inst,
			uint64_t *counters)
{
	struct mock *state = omci->priv;
	unsigned int n;

	state->pm_reads++;
	if (!mock_pm_served(inst->class_id) || !state->gem_source)
		return -1;
	state->sample_reads += state->sampling;
	for (n = 3; n <= 7; n++)
		counters[n] = state->gem_counters[n];
	return state->gem_absent;
}

/**
 * mock_pm_sample - count the begin or the end of a PM sample
 * @omci: the core
 * @begin: true at the begin, false at the end
 */
static void mock_pm_sample(struct omci *omci, bool begin)
{
	struct mock *state = omci->priv;

	state->sampling = begin;
	if (begin)
		state->sample_begins++;
	else
		state->sample_ends++;
}

/**
 * mock_image_begin - start a download into the image buffer
 * @omci: the core
 * @instance: the software image instance
 * @size: the size of the image
 *
 * Return: 0, or -1 for an image larger than the buffer.
 */
static int mock_image_begin(struct omci *omci, uint16_t instance, uint32_t size)
{
	struct mock *state = omci->priv;

	if (size > sizeof(state->image))
		return -1;
	state->image_size = size;
	state->image_written = 0;
	state->image_begins++;
	memset(state->image, 0, sizeof(state->image));
	return 0;
}

/**
 * mock_image_write - store a part of the image
 * @omci: the core
 * @instance: the software image instance
 * @offset: the position of the part in the image
 * @data: the part
 * @len: its length
 *
 * Return: 0, or -1 when the part ends past the buffer.
 */
static int mock_image_write(struct omci *omci, uint16_t instance,
			    uint32_t offset, const uint8_t *data, size_t len)
{
	struct mock *state = omci->priv;

	if (offset + len > sizeof(state->image))
		return -1;
	memcpy(state->image + offset, data, len);
	state->image_written = offset + len;
	return 0;
}

/**
 * mock_image_verify - count the start of an image check
 * @omci: the core
 * @instance: the software image instance
 * @size: the size of the image
 *
 * Return: 0.
 */
static int mock_image_verify(struct omci *omci, uint16_t instance,
			     uint32_t size)
{
	struct mock *state = omci->priv;

	state->image_verifies++;
	return 0;
}

/**
 * mock_image_discard - count a dropped image
 * @omci: the core
 * @instance: the software image instance
 */
static void mock_image_discard(struct omci *omci, uint16_t instance)
{
	struct mock *state = omci->priv;

	state->image_discards++;
}

static const struct omci_ops mock_ops = {
	.now_ms = mock_now,
	.tx = mock_tx,
	.seed = mock_seed,
	.mib_changed = mock_changed,
	.mib_reset = mock_reset,
	.reboot = mock_reboot,
	.pm_read = mock_pm_read,
	.pm_sample = mock_pm_sample,
	.image_begin = mock_image_begin,
	.image_write = mock_image_write,
	.image_verify = mock_image_verify,
	.image_discard = mock_image_discard,
};

void *__real_calloc(size_t count, size_t size);
void *__wrap_calloc(size_t count, size_t size);

/**
 * __wrap_calloc - calloc() for the objects of test-core, which can fail
 * @count: the number of elements
 * @size: the size of one
 *
 * Return: NULL while calloc_fail is set, else the memory of calloc().
 */
void *__wrap_calloc(size_t count, size_t size)
{
	if (calloc_fail)
		return NULL;
	return __real_calloc(count, size);
}

/**
 * t_seed_full - seed the MIB the daemon seeds
 * @omci: the core
 */
static void t_seed_full(struct omci *omci)
{
	seed_mib(omci, &seed_cfg, &seed_caps);
}

static const struct omci_ops seed_ops = {
	.now_ms = mock_now,
	.tx = mock_tx,
	.seed = t_seed_full,
};

/**
 * t_seed_gpon - seed the MIB the daemon seeds on a G-PON device
 * @omci: the core
 */
static void t_seed_gpon(struct omci *omci)
{
	struct seed_caps caps = seed_caps;

	caps.mode = PON_MODE_GPON;
	seed_mib(omci, &seed_cfg, &caps);
}

static const struct omci_ops seed_gpon_ops = {
	.now_ms = mock_now,
	.tx = mock_tx,
	.seed = t_seed_gpon,
};

/**
 * tx_clear - forget the PDUs the mock holds
 */
static void tx_clear(void)
{
	mock.tx_count = 0;
}

/**
 * last_tx - the last PDU the core sent
 *
 * Return: the PDU, or NULL when the mock holds none.
 */
static const uint8_t *last_tx(void)
{
	return mock.tx_count ? mock.tx[mock.tx_count - 1] : NULL;
}

/**
 * request_send - deliver a request and collect what the core sends
 * @extended: build an extended PDU
 * @tci: the transaction id
 * @mt: the message type with its AR bit
 * @class_id: the class
 * @instance: the instance
 * @contents: the message contents, or NULL
 * @len: the length of @contents
 *
 * The PDUs the mock held before are forgotten first.
 *
 * Return: the number of PDUs the core sent.
 */
static size_t request_send(bool extended, uint16_t tci, uint8_t mt,
			   uint16_t class_id, uint16_t instance,
			   const uint8_t *contents, size_t len)
{
	struct omci_msg msg;

	omci_msg_init(&msg, extended, tci, mt, class_id, instance);
	if (contents)
		omci_msg_put(&msg, contents, len);
	omci_msg_finish(&msg);
	tx_clear();
	omci_rx(&omci, msg.buf, msg.len);
	return mock.tx_count;
}

/**
 * request - deliver a baseline request
 * @tci: the transaction id
 * @mt: the message type
 * @class_id: the class
 * @instance: the instance
 * @contents: the message contents, or NULL
 * @len: the length of @contents
 * @ar: set the AR bit
 *
 * Return: the number of PDUs the core sent.
 */
static size_t request(uint16_t tci, uint8_t mt, uint16_t class_id,
		      uint16_t instance, const uint8_t *contents, size_t len,
		      bool ar)
{
	return request_send(false, tci, mt | (ar ? OMCI_MT_AR : 0), class_id,
			    instance, contents, len);
}

/**
 * request_ext - deliver an extended request with the AR bit
 * @tci: the transaction id
 * @mt: the message type
 * @class_id: the class
 * @instance: the instance
 * @contents: the message contents, or NULL
 * @len: the length of @contents
 *
 * Return: the number of PDUs the core sent.
 */
static size_t request_ext(uint16_t tci, uint8_t mt, uint16_t class_id,
			  uint16_t instance, const uint8_t *contents,
			  size_t len)
{
	return request_send(true, tci, mt | OMCI_MT_AR, class_id, instance,
			    contents, len);
}

/**
 * reply_contents - the contents of the last PDU the core sent
 *
 * Return: the bytes after the header of its format, or NULL when the mock
 * holds none.
 */
static const uint8_t *reply_contents(void)
{
	const uint8_t *pdu = last_tx();

	if (!pdu)
		return NULL;
	return pdu[3] == OMCI_DEVID_EXTENDED ? pdu + OMCI_EXTENDED_HEADER :
					       pdu + OMCI_BASELINE_HEADER;
}

/**
 * refusal_take - send a Delete that the core refuses
 * @tci: the transaction id
 *
 * Return: the number of warnings logged so far.
 */
static unsigned int refusal_take(uint16_t tci)
{
	CHECK_EQ(request(tci, OMCI_MT_DELETE, 268, 0x0f00, NULL, 0, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_UNKNOWN_INSTANCE);

	return fake_backend.logs[LOG_WARNING];
}

/**
 * test_reject_report - each kind of refusal is logged once
 *
 * A Get that succeeds logs nothing. The first refusal of a class and a
 * message type logs a warning; its repeats are counted at debug level,
 * however many there are. A new kind logs a warning again, until
 * OMCI_REJECT_KINDS_MAX kinds are known; then one more warning says that
 * new kinds are not logged.
 */
static void test_reject_report(void)
{
	uint8_t get[2] = { 0x20, 0x00 };
	unsigned int i, debug;

	CHECK_EQ(request(0x0100, OMCI_MT_GET, 256, 0, get, 2, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], 0);

	CHECK_EQ(refusal_take(0x0101), 1);
	debug = fake_backend.logs[LOG_DEBUG];
	for (i = 0; i < 2 * OMCI_REJECT_KINDS_MAX; i++)
		CHECK_EQ(refusal_take(0x0102 + i), 1);
	CHECK_EQ(fake_backend.logs[LOG_DEBUG],
		 debug + 2 * OMCI_REJECT_KINDS_MAX);
	CHECK_EQ(omci.rejects[0].count, 2 * OMCI_REJECT_KINDS_MAX + 1);

	CHECK_EQ(request(0x0180, OMCI_MT_GET, 268, 0x0f00, get, 2, true), 1);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], 2);
	for (i = 2; i < OMCI_REJECT_KINDS_MAX; i++)
		CHECK_EQ(request(0x0181 + i, OMCI_MT_DELETE, 9000 + i, 0, NULL,
				 0, true), 1);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], OMCI_REJECT_KINDS_MAX);
	CHECK_EQ(request(0x01c0, OMCI_MT_DELETE, 8999, 0, NULL, 0, true), 1);
	CHECK_EQ(request(0x01c1, OMCI_MT_DELETE, 8998, 0, NULL, 0, true), 1);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], OMCI_REJECT_KINDS_MAX + 1);
	CHECK_EQ(refusal_take(0x01c2), OMCI_REJECT_KINDS_MAX + 1);
}

/**
 * test_frame - the parse and the build of baseline and extended PDUs
 *
 * A baseline PDU of 44 or 48 bytes parses; one of 45 bytes or with an
 * unknown device identifier does not. An extended PDU needs the contents
 * its header announces, at most 1966 bytes. A built baseline PDU ends in
 * the trailer; a built extended PDU carries its contents length.
 */
static void test_frame(void)
{
	struct omci_frame frame;
	struct omci_msg msg;
	uint8_t pdu[OMCI_PDU_MAX];

	memset(pdu, 0, sizeof(pdu));
	omci_set_u16(pdu, 0x8123);
	pdu[2] = OMCI_MT_AR | OMCI_MT_GET;
	pdu[3] = OMCI_DEVID_BASELINE;
	omci_set_u16(pdu + 4, 256);
	CHECK_EQ(omci_frame_parse(pdu, 44, &frame), 0);
	CHECK_EQ(frame.tci, 0x8123);
	CHECK(frame.priority);
	CHECK(frame.ar);
	CHECK(!frame.ak);
	CHECK_EQ(frame.mt, OMCI_MT_GET);
	CHECK_EQ(frame.class_id, 256);
	CHECK_EQ(frame.len, 32);
	CHECK_EQ(omci_frame_parse(pdu, 48, &frame), 0);
	CHECK_EQ(omci_frame_parse(pdu, 45, &frame), -1);
	pdu[3] = 0x0c;
	CHECK_EQ(omci_frame_parse(pdu, 44, &frame), -1);

	pdu[3] = OMCI_DEVID_EXTENDED;
	omci_set_u16(pdu + 8, 0xf805);
	CHECK_EQ(omci_frame_parse(pdu, 15, &frame), 0);
	CHECK(frame.extended);
	CHECK(!frame.priority);
	CHECK_EQ(frame.len, 5);
	CHECK_EQ(omci_frame_parse(pdu, 14, &frame), -1);
	omci_set_u16(pdu + 8, OMCI_EXTENDED_CONTENTS_MAX);
	CHECK_EQ(omci_frame_parse(pdu, OMCI_PDU_MAX, &frame), 0);
	CHECK_EQ(frame.len, OMCI_EXTENDED_CONTENTS_MAX);
	omci_set_u16(pdu + 8, OMCI_EXTENDED_CONTENTS_MAX + 1);
	CHECK_EQ(omci_frame_parse(pdu, OMCI_PDU_MAX, &frame), -1);

	omci_msg_init(&msg, false, 0x0042, OMCI_MT_SET | OMCI_MT_AK, 268, 7);
	omci_msg_put_u8(&msg, 0);
	CHECK_EQ(omci_msg_finish(&msg), OMCI_BASELINE_LEN);
	CHECK_EQ(msg.buf[2], OMCI_MT_SET | OMCI_MT_AK);
	CHECK_EQ(msg.buf[3], OMCI_DEVID_BASELINE);
	CHECK_EQ(omci_get_u16(msg.buf + 42), OMCI_TRAILER_CPCS_SDU_LEN);
	CHECK_EQ(msg.buf[40], 0);

	omci_msg_init(&msg, true, 0x0042, OMCI_MT_SET | OMCI_MT_AK, 268, 7);
	omci_msg_put_u8(&msg, 0);
	CHECK_EQ(omci_msg_finish(&msg), OMCI_EXTENDED_HEADER + 1);
	CHECK_EQ(omci_get_u16(msg.buf + 8), 1);
}

/**
 * test_create_set_get - create, set and get a GEM port network CTP
 *
 * The create carries port-id 2306, T-CONT pointer 0x8000, direction
 * bidirectional, traffic management pointer upstream 0x8000, both traffic
 * descriptors 0, priority queue pointer downstream 0 and encryption key
 * ring 1 (ITU-T G.988 clause 9.2.3). A second create, a create of an
 * unknown class and a create of a class the OLT cannot create are
 * refused. A Get of a bit that names no attribute answers attributes
 * failed; a Get of an unknown instance answers unknown instance.
 */
static void test_create_set_get(void)
{
	uint8_t create[14] = {
		0x09, 0x02,
		0x80, 0x00,
		0x03,
		0x80, 0x00,
		0x00, 0x00,
		0x00, 0x00,
		0x00, 0x00,
		0x01,
	};
	uint8_t set[4] = { 0x80, 0x00, 0x00, 0x64 };
	uint8_t get[2] = { 0x80, 0x00 };
	uint8_t bad_get[2] = { 0x80, 0x01 };
	const uint8_t *contents;
	struct mib_inst *inst;
	unsigned int changed = mock.changed;

	CHECK_EQ(mib_mds_get(&omci.mib), 0);
	CHECK_EQ(request(1, OMCI_MT_CREATE, 268, 1, create, sizeof(create),
			 true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	CHECK_EQ(last_tx()[2], OMCI_MT_CREATE | OMCI_MT_AK);
	inst = mib_inst_find(&omci.mib, 268, 1);
	CHECK(inst);
	CHECK_EQ(mib_attr_uint(inst, 1), 2306);
	CHECK_EQ(mib_attr_uint(inst, 3), 3);
	CHECK_EQ(mib_attr_uint(inst, 10), 1);
	CHECK_EQ(inst->creator, ME_CREATED_BY_OLT);
	CHECK_EQ(mib_mds_get(&omci.mib), 1);
	CHECK_EQ(mock.changed, changed + 1);

	CHECK_EQ(request(2, OMCI_MT_CREATE, 268, 1, create, sizeof(create),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_INSTANCE_EXISTS);
	CHECK_EQ(mib_mds_get(&omci.mib), 1);

	CHECK_EQ(request(3, OMCI_MT_CREATE, 9999, 1, create, sizeof(create),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_UNKNOWN_ME);

	CHECK_EQ(request(4, OMCI_MT_CREATE, 262, 5, create, sizeof(create),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_NOT_SUPPORTED);

	CHECK_EQ(request(5, OMCI_MT_SET, 268, 1, set, sizeof(set), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(mib_attr_uint(inst, 1), 100);
	CHECK_EQ(mib_mds_get(&omci.mib), 2);

	CHECK_EQ(request(6, OMCI_MT_GET, 268, 1, get, sizeof(get), true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	CHECK_EQ(omci_get_u16(contents + 1), 0x8000);
	CHECK_EQ(omci_get_u16(contents + 3), 100);
	CHECK_EQ(omci_get_u16(contents + 28), 0);
	CHECK_EQ(omci_get_u16(contents + 30), 0);
	CHECK_EQ(mib_mds_get(&omci.mib), 2);

	CHECK_EQ(request(7, OMCI_MT_GET, 268, 1, bad_get, sizeof(bad_get),
			 true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(omci_get_u16(contents + 1), 0x8000);
	CHECK_EQ(omci_get_u16(contents + 28), 0x0001);

	CHECK_EQ(request(8, OMCI_MT_GET, 268, 2, get, sizeof(get), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_UNKNOWN_INSTANCE);
}

/**
 * test_duplicate - the replay cache of each protocol entity and a Set that
 *		    cannot be interpreted
 *
 * A repeated request answers the cached response without executing again
 * (ITU-T G.988 clause B.2.2). A Set with a bit that names no attribute
 * answers parameter error and leaves the stored value alone. A request
 * of another message type or instance with the TCI of the last one is
 * executed.
 */
static void test_duplicate(void)
{
	uint8_t set[4] = { 0x80, 0x00, 0x00, 0x65 };
	uint8_t get[2] = { 0x80, 0x00 };
	uint8_t first[OMCI_PDU_MAX];
	unsigned int changed;
	size_t first_len;
	uint64_t sent;

	CHECK_EQ(request(0x0010, OMCI_MT_SET, 268, 1, set, sizeof(set), true),
		 1);
	memcpy(first, last_tx(), mock.tx_len[0]);
	first_len = mock.tx_len[0];
	CHECK_EQ(mib_mds_get(&omci.mib), 3);

	set[3] = 0x66;
	sent = omci.stats.tx;
	CHECK_EQ(request(0x0010, OMCI_MT_SET, 268, 1, set, sizeof(set), true),
		 1);
	CHECK_EQ(omci.stats.tx, sent + 1);
	CHECK_EQ(mock.tx_len[0], first_len);
	CHECK_MEM(mock.tx[0], first, first_len);
	CHECK_EQ(mib_mds_get(&omci.mib), 3);
	CHECK_EQ(mib_attr_uint(mib_inst_find(&omci.mib, 268, 1), 1), 0x65);
	CHECK_EQ(omci.stats.duplicates, 1);

	CHECK_EQ(request(0x8010, OMCI_MT_SET, 268, 1, set, sizeof(set), true),
		 1);
	CHECK(mock.tx_high[0]);
	CHECK_EQ(mib_attr_uint(mib_inst_find(&omci.mib, 268, 1), 1), 0x66);
	CHECK_EQ(mib_mds_get(&omci.mib), 4);

	CHECK_EQ(request(0x0011, OMCI_MT_SET, 268, 1, set, sizeof(set), false),
		 0);
	CHECK_EQ(mib_mds_get(&omci.mib), 5);
	CHECK_EQ(omci.stats.rx_unacknowledged, 1);

	set[0] = 0x80;
	set[1] = 0x01;
	set[3] = 0x77;
	changed = mock.changed;
	CHECK_EQ(request(0x0012, OMCI_MT_SET, 268, 1, set, sizeof(set), true),
		 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);
	CHECK_EQ(mib_attr_uint(mib_inst_find(&omci.mib, 268, 1), 1), 0x66);
	CHECK_EQ(mib_mds_get(&omci.mib), 5);
	CHECK_EQ(mock.changed, changed);

	CHECK_EQ(request(0x0012, OMCI_MT_GET, 268, 1, get, sizeof(get), true),
		 1);
	CHECK_EQ(last_tx()[2], OMCI_MT_GET | OMCI_MT_AK);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(omci_get_u16(reply_contents() + 3), 0x66);
	CHECK_EQ(request(0x0012, OMCI_MT_GET, 268, 2, get, sizeof(get), true),
		 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_UNKNOWN_INSTANCE);
	CHECK_EQ(omci.stats.duplicates, 1);
}

/**
 * test_tx_refused - a response the transport refuses is not counted as sent
 *
 * The response and the repeat of the request answered from the cache both
 * meet a full transport; the count of messages sent stays.
 */
static void test_tx_refused(void)
{
	uint8_t get[2] = { 0x20, 0x00 };
	uint64_t sent = omci.stats.tx;
	uint64_t dups = omci.stats.duplicates;

	mock.tx_full = true;
	CHECK_EQ(request(0x0013, OMCI_MT_GET, 256, 0, get, sizeof(get), true),
		 0);
	CHECK_EQ(omci.stats.tx, sent);
	CHECK_EQ(request(0x0013, OMCI_MT_GET, 256, 0, get, sizeof(get), true),
		 0);
	CHECK_EQ(omci.stats.duplicates, dups + 1);
	CHECK_EQ(omci.stats.tx, sent);
	mock.tx_full = false;
	CHECK_EQ(request(0x0013, OMCI_MT_GET, 256, 0, get, sizeof(get), true),
		 1);
	CHECK_EQ(omci.stats.tx, sent + 1);
}

/**
 * test_set_refused - a Set whose values do not fit writes nothing
 *
 * A baseline Set whose values exceed 30 bytes and an extended Set whose
 * contents end early answer parameter error; the MIB, the MIB data sync
 * counter and the change callback stay as they were.
 */
static void test_set_refused(void)
{
	uint8_t set[OMCI_BASELINE_CONTENTS] = { 0xb8, 0x00, 0x01 };
	uint8_t ext_set[4] = { 0xc0, 0x00, 0x00, 0x77 };
	uint8_t mds = mib_mds_get(&omci.mib);
	unsigned int changed = mock.changed;
	struct mib_inst *host, *gem;

	seed_inst(&omci, ME_CLASS_IP_HOST, 1);
	host = mib_inst_find(&omci.mib, ME_CLASS_IP_HOST, 1);
	CHECK(host);
	if (!host)
		return;

	CHECK_EQ(request(0x0d00, OMCI_MT_SET, ME_CLASS_IP_HOST, 1, set,
			 sizeof(set), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);
	CHECK_EQ(mib_attr_uint(host, 1), 0);

	gem = mib_inst_find(&omci.mib, 268, 1);
	CHECK_EQ(request_ext(0x0d01, OMCI_MT_SET, 268, 1, ext_set,
			     sizeof(ext_set)), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);
	CHECK_EQ(mib_attr_uint(gem, 1), 0x66);

	CHECK_EQ(mib_mds_get(&omci.mib), mds);
	CHECK_EQ(mock.changed, changed);
	mib_inst_delete(&omci.mib, host);
	omci_omcc_set(&omci, false);
	omci_omcc_set(&omci, true);
}

/**
 * test_delete - a Delete removes an instance the OLT created
 *
 * A Delete of ONU-G is not supported. A Delete of the GEM port network CTP
 * removes it and moves the MIB data sync; a second one answers unknown
 * instance.
 */
static void test_delete(void)
{
	CHECK_EQ(request(0x20, OMCI_MT_DELETE, 256, 0, NULL, 0, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_NOT_SUPPORTED);

	CHECK_EQ(request(0x21, OMCI_MT_DELETE, 268, 1, NULL, 0, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK(!mib_inst_find(&omci.mib, 268, 1));
	CHECK_EQ(mib_mds_get(&omci.mib), 6);

	CHECK_EQ(request(0x22, OMCI_MT_DELETE, 268, 1, NULL, 0, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_UNKNOWN_INSTANCE);
	CHECK_EQ(mib_mds_get(&omci.mib), 6);
}

/**
 * test_upload - MIB upload and MIB upload next
 *
 * The first segment carries the MIB data sync attribute of ONU data. A
 * segment past the count, or any segment after OMCI_SNAPSHOT_TIMEOUT_MS,
 * answers empty contents.
 */
static void test_upload(void)
{
	uint8_t seq[2] = { 0, 0 };
	const uint8_t *contents;
	unsigned int count;

	CHECK_EQ(request(0x30, OMCI_MT_MIB_UPLOAD, 2, 0, NULL, 0, true), 1);
	contents = reply_contents();
	count = omci_get_u16(contents);
	CHECK(count >= 6);

	CHECK_EQ(request(0x31, OMCI_MT_MIB_UPLOAD_NEXT, 2, 0, seq, 2, true), 1);
	contents = reply_contents();
	CHECK_EQ(omci_get_u16(contents), 2);
	CHECK_EQ(omci_get_u16(contents + 2), 0);
	CHECK_EQ(omci_get_u16(contents + 4), 0x8000);
	CHECK_EQ(contents[6], 6);

	omci_set_u16(seq, count);
	CHECK_EQ(request(0x32, OMCI_MT_MIB_UPLOAD_NEXT, 2, 0, seq, 2, true), 1);
	contents = reply_contents();
	CHECK_EQ(omci_get_u16(contents), 0);
	CHECK_EQ(omci_get_u16(contents + 4), 0);

	omci_set_u16(seq, 1);
	CHECK_EQ(request(0x33, OMCI_MT_MIB_UPLOAD_NEXT, 2, 0, seq, 2, true), 1);
	contents = reply_contents();
	CHECK_EQ(omci_get_u16(contents), ME_CLASS_SOFTWARE_IMAGE);
	CHECK_EQ(omci_get_u16(contents + 2), 0);

	mock.now += OMCI_SNAPSHOT_TIMEOUT_MS + 1;
	omci_poll(&omci);
	omci_set_u16(seq, 0);
	CHECK_EQ(request(0x34, OMCI_MT_MIB_UPLOAD_NEXT, 2, 0, seq, 2, true), 1);
	CHECK_EQ(omci_get_u16(reply_contents()), 0);
}

/**
 * upload_supported_check - check the attribute mask of one uploaded
 * instance
 * @contents: the contents of the MIB upload next response
 *
 * Return: true when the class of the instance has an attribute that is
 * not supported.
 */
static bool upload_supported_check(const uint8_t *contents)
{
	const struct me_class *cls = me_class_find(omci_get_u16(contents));
	uint16_t mask = omci_get_u16(contents + 4);
	bool partial = false;
	unsigned int n;

	CHECK(cls);
	for (n = 1; cls && n <= cls->n_attrs; n++) {
		if (cls->attrs[n - 1].flags & ME_ATTR_SUPPORTED)
			continue;
		partial = true;
		CHECK(!(mask & ME_ATTR_MASK(n)));
	}
	return partial;
}

/**
 * test_upload_supported - the MIB upload leaves out each attribute that the
 * dictionary marks as not supported
 */
static void test_upload_supported(void)
{
	uint8_t bridge[] = { 0x00, 0x01, 0x00, 0x80, 0x00, 0x14, 0x00, 0x02,
			     0x00, 0x0f, 0x00 };
	uint8_t port[] = { 0x00, 0x09, 0x01, 0x01, 0x01, 0x01 };
	unsigned int count, seq, partial = 0;
	uint16_t tci = 0x0e40;
	uint8_t next[2];

	CHECK_EQ(request(tci++, OMCI_MT_CREATE, ME_CLASS_BRIDGE, 9, bridge,
			 sizeof(bridge), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, ME_CLASS_BRIDGE_PORT, 9, port,
			 sizeof(port), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(request(tci++, OMCI_MT_MIB_UPLOAD, ME_CLASS_ONU_DATA, 0, NULL,
			 0, true), 1);
	count = omci_get_u16(reply_contents());
	for (seq = 0; seq < count; seq++) {
		omci_set_u16(next, seq);
		CHECK_EQ(request(tci++, OMCI_MT_MIB_UPLOAD_NEXT,
				 ME_CLASS_ONU_DATA, 0, next, sizeof(next),
				 true), 1);
		partial += upload_supported_check(reply_contents());
	}
	CHECK(partial > 0);
	CHECK_EQ(request(tci++, OMCI_MT_DELETE, ME_CLASS_BRIDGE_PORT, 9, NULL,
			 0, true), 1);
	CHECK_EQ(request(tci++, OMCI_MT_DELETE, ME_CLASS_BRIDGE, 9, NULL, 0,
			 true), 1);
}

/**
 * test_count_refused - a refused get all alarms or MIB upload counts 0
 *
 * Both responses carry a count and no result field, in the baseline set
 * (ITU-T G.988 clauses A.2.10 and A.2.14) as in the extended set
 * (clauses A.3.10 and A.3.14).
 */
static void test_count_refused(void)
{
	uint8_t mode[1] = { 0 };
	uint64_t failures = omci.stats.failures;
	const uint8_t *pdu;

	CHECK_EQ(request(0x0e00, OMCI_MT_MIB_UPLOAD, ME_CLASS_ONU_DATA, 1, NULL,
			 0, true), 1);
	CHECK_EQ(omci_get_u16(reply_contents()), 0);
	CHECK_EQ(request(0x0e01, OMCI_MT_GET_ALL_ALARMS, ME_CLASS_ONU_DATA, 1,
			 mode, sizeof(mode), true), 1);
	CHECK_EQ(omci_get_u16(reply_contents()), 0);
	CHECK_EQ(request(0x0e02, OMCI_MT_GET_ALL_ALARMS, ME_CLASS_ONU_G, 0,
			 mode, sizeof(mode), true), 1);
	CHECK_EQ(omci_get_u16(reply_contents()), 0);

	CHECK_EQ(request_ext(0x0e03, OMCI_MT_MIB_UPLOAD, ME_CLASS_ONU_DATA, 1,
			     NULL, 0), 1);
	pdu = last_tx();
	CHECK_EQ(omci_get_u16(pdu + 8), 2);
	CHECK_EQ(omci_get_u16(reply_contents()), 0);
	CHECK_EQ(omci.stats.failures, failures + 4);
	omci_omcc_set(&omci, false);
	omci_omcc_set(&omci, true);
}

/**
 * test_upload_other_set - a MIB upload next in the other message set
 *
 * It answers as out of range: zeroed contents in the baseline set, none
 * in the extended set. A next in the set of the upload still answers.
 */
static void test_upload_other_set(void)
{
	static const uint8_t zero[OMCI_BASELINE_CONTENTS];
	uint8_t seq[2] = { 0, 0 };

	CHECK_EQ(request_ext(0x0e10, OMCI_MT_MIB_UPLOAD, ME_CLASS_ONU_DATA, 0,
			     NULL, 0), 1);
	CHECK(omci_get_u16(reply_contents()) > 0);
	CHECK_EQ(request(0x0e11, OMCI_MT_MIB_UPLOAD_NEXT, ME_CLASS_ONU_DATA, 0,
			 seq, sizeof(seq), true), 1);
	CHECK_MEM(reply_contents(), zero, sizeof(zero));

	CHECK_EQ(request(0x0e12, OMCI_MT_MIB_UPLOAD, ME_CLASS_ONU_DATA, 0, NULL,
			 0, true), 1);
	CHECK(omci_get_u16(reply_contents()) > 0);
	CHECK_EQ(request_ext(0x0e13, OMCI_MT_MIB_UPLOAD_NEXT, ME_CLASS_ONU_DATA,
			     0, seq, sizeof(seq)), 1);
	CHECK_EQ(omci_get_u16(last_tx() + 8), 0);
	CHECK_EQ(request(0x0e14, OMCI_MT_MIB_UPLOAD_NEXT, ME_CLASS_ONU_DATA, 0,
			 seq, sizeof(seq), true), 1);
	CHECK_EQ(omci_get_u16(reply_contents()), ME_CLASS_ONU_DATA);
	omci_omcc_set(&omci, false);
	omci_omcc_set(&omci, true);
}

/**
 * test_upload_extended - an extended MIB upload groups the instances of a
 *			  class
 *
 * Each extended MIB upload next response carries whole instance records
 * of one class, as many as fit (ITU-T G.988 clause A.2.16): every
 * uploaded instance comes once, the two T-CONTs of the mock in one
 * response.
 */
static void test_upload_extended(void)
{
	unsigned int count, seq, records = 0, uploaded = 0, tconts = 0;
	struct mib_inst *inst;
	uint16_t tci = 0x0e20;
	uint8_t next[2];

	mib_for_each_inst(&omci.mib, inst) {
		if (inst->cls->flags & ME_CLASS_UPLOAD)
			uploaded++;
	}
	CHECK_EQ(request_ext(tci++, OMCI_MT_MIB_UPLOAD, ME_CLASS_ONU_DATA, 0,
			     NULL, 0), 1);
	count = omci_get_u16(reply_contents());
	CHECK(count > 0 && count < uploaded);
	for (seq = 0; seq < count; seq++) {
		const uint8_t *contents;
		size_t len, pos = 0;
		uint16_t class_id = 0;

		omci_set_u16(next, seq);
		CHECK_EQ(request_ext(tci++, OMCI_MT_MIB_UPLOAD_NEXT,
				     ME_CLASS_ONU_DATA, 0, next, sizeof(next)),
			 1);
		contents = reply_contents();
		len = omci_get_u16(last_tx() + 8);
		CHECK(len > 0);
		while (pos + OMCI_UPLOAD_RECORD_HEADER <= len) {
			if (pos)
				CHECK_EQ(omci_get_u16(contents + pos + 2),
					 class_id);
			class_id = omci_get_u16(contents + pos + 2);
			if (class_id == ME_CLASS_TCONT && pos)
				tconts++;
			records++;
			pos += OMCI_UPLOAD_RECORD_HEADER +
			       omci_get_u16(contents + pos);
		}
		CHECK_EQ(pos, len);
	}
	CHECK_EQ(records, uploaded);
	CHECK(tconts > 0);
	omci_omcc_set(&omci, false);
	omci_omcc_set(&omci, true);
}

/**
 * upload_segment_of - run MIB upload next up to a segment of a class
 * @tci: the TCI of the first MIB upload next; each next adds 1
 * @count: the number of segments of the upload
 * @class_id: the class
 * @nth: 0 for the first segment of the class
 *
 * Return: the contents of the segment, or NULL when the upload holds fewer.
 */
static const uint8_t *upload_segment_of(uint16_t tci, unsigned int count,
					uint16_t class_id, unsigned int nth)
{
	uint8_t seq[2];
	unsigned int i;

	for (i = 0; i < count; i++) {
		const uint8_t *contents;

		omci_set_u16(seq, i);
		request(tci + i, OMCI_MT_MIB_UPLOAD_NEXT, 2, 0, seq, 2, true);
		contents = reply_contents();
		if (omci_get_u16(contents) != class_id)
			continue;
		if (!nth--)
			return contents;
	}
	return NULL;
}

/**
 * upload_segment_check - check a segment of the wide attribute class
 * @contents: the segment, or NULL
 * @attr: the attribute it must carry
 * @fill: the value of every byte of the attribute
 */
static void upload_segment_check(const uint8_t *contents, unsigned int attr,
				 uint8_t fill)
{
	uint8_t expect[WIDE_NARROW_LEN];

	CHECK(contents);
	if (!contents)
		return;

	memset(expect, fill, sizeof(expect));
	CHECK_EQ(omci_get_u16(contents + 4), ME_ATTR_MASK(attr));
	CHECK_MEM(contents + 6, expect, sizeof(expect));
}

/**
 * test_upload_wide - an attribute too wide for a segment is left out
 *
 * The class of three attributes uploads its two narrow attributes in two
 * segments.
 */
static void test_upload_wide(void)
{
	struct mib_inst *inst;
	unsigned int count;

	inst = mib_inst_create(&omci.mib, &wide_class, 1, ME_CREATED_BY_ONU);
	CHECK(inst);
	if (!inst)
		return;
	memset(mib_attr_ptr(inst, 1), 0x11, WIDE_NARROW_LEN);
	memset(mib_attr_ptr(inst, 2), 0x22, WIDE_WIDE_LEN);
	memset(mib_attr_ptr(inst, 3), 0x33, WIDE_NARROW_LEN);

	CHECK_EQ(request(0x0a00, OMCI_MT_MIB_UPLOAD, 2, 0, NULL, 0, true), 1);
	count = omci_get_u16(reply_contents());

	upload_segment_check(upload_segment_of(0x0a01, count, WIDE_CLASS, 0), 1,
			     0x11);
	upload_segment_check(upload_segment_of(0x0b01, count, WIDE_CLASS, 1), 3,
			     0x33);
	CHECK(!upload_segment_of(0x0c01, count, WIDE_CLASS, 2));

	mib_inst_delete(&omci.mib, inst);
}

/**
 * test_upload_gp_buffer - check that the MIB upload leaves out ME 308
 *
 * ITU-T G.988 clause 9.12.12: the general purpose buffer is not captured
 * in a MIB upload.
 */
static void test_upload_gp_buffer(void)
{
	const struct me_class *cls = me_class_find(ME_CLASS_GP_BUFFER);
	struct mib_inst *inst;
	unsigned int count;

	CHECK(cls);
	if (!cls)
		return;
	inst = mib_inst_create(&omci.mib, cls, 1, ME_CREATED_BY_OLT);
	CHECK(inst);
	if (!inst)
		return;

	CHECK_EQ(request(0x0d00, OMCI_MT_MIB_UPLOAD, 2, 0, NULL, 0, true), 1);
	count = omci_get_u16(reply_contents());
	CHECK(!upload_segment_of(0x0d01, count, ME_CLASS_GP_BUFFER, 0));

	mib_inst_delete(&omci.mib, inst);
}

/**
 * test_alarms - an alarm, get all alarms and an alarm the queue refuses
 *
 * A raised alarm goes out once with sequence number 1. Get all alarms sets
 * the sequence number to 0 and reports the alarm. An alarm that the full
 * transmit queue refuses goes out with the next flush.
 */
static void test_alarms(void)
{
	struct mib_inst *onu = mib_inst_find(&omci.mib, ME_CLASS_ONU_G, 0);
	uint8_t mode[1] = { 0 };
	uint8_t seq[2] = { 0, 0 };
	const uint8_t *pdu, *contents;

	tx_clear();
	omci_alarm_set(&omci, onu, 7, true);
	CHECK(omci_alarm_get(onu, 7));
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 1);
	pdu = last_tx();
	CHECK_EQ(pdu[2], OMCI_MT_ALARM);
	CHECK_EQ(omci_get_u16(pdu), 0);
	CHECK_EQ(omci_get_u16(pdu + 4), 256);
	contents = pdu + OMCI_BASELINE_HEADER;
	CHECK_EQ(contents[0], 0x01);
	CHECK_EQ(contents[31], 1);
	CHECK_EQ(omci.alarm_seq, 1);

	tx_clear();
	omci_alarm_set(&omci, onu, 7, true);
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 0);

	CHECK_EQ(request(0x40, OMCI_MT_GET_ALL_ALARMS, 2, 0, mode, 1, true), 1);
	CHECK_EQ(omci_get_u16(reply_contents()), 1);
	CHECK_EQ(omci.alarm_seq, 0);
	CHECK_EQ(request(0x41, OMCI_MT_GET_ALL_ALARMS_NEXT, 2, 0, seq, 2, true),
		 1);
	contents = reply_contents();
	CHECK_EQ(omci_get_u16(contents), 256);
	CHECK_EQ(omci_get_u16(contents + 2), 0);
	CHECK_EQ(contents[4], 0x01);
	omci_set_u16(seq, 1);
	CHECK_EQ(request(0x42, OMCI_MT_GET_ALL_ALARMS_NEXT, 2, 0, seq, 2, true),
		 1);
	CHECK_EQ(omci_get_u16(reply_contents()), 0);

	tx_clear();
	mock.tx_full = true;
	omci_alarm_set(&omci, onu, 7, false);
	CHECK_EQ(omci_flush(&omci), 1);
	CHECK_EQ(omci.alarm_seq, 0);
	mock.tx_full = false;
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(omci.alarm_seq, 1);
	CHECK_EQ(last_tx()[OMCI_BASELINE_HEADER], 0);
}

/**
 * test_sync_time_reboot - synchronize time, reboot and an unsupported test
 *
 * The reboot callback runs after the Reboot response was sent.
 */
static void test_sync_time_reboot(void)
{
	static const uint8_t bad_times[][7] = {
		{ 0x07, 0xea, 13, 23, 14, 7, 30 },
		{ 0x07, 0xea, 9, 32, 14, 7, 30 },
		{ 0x07, 0xea, 9, 23, 24, 7, 30 },
		{ 0x07, 0xea, 9, 23, 14, 60, 30 },
		{ 0x07, 0xea, 9, 23, 14, 7, 60 },
	};
	uint8_t time[7] = { 0x07, 0xea, 9, 23, 14, 7, 30 };
	uint8_t no_date[7] = { 0, 0, 0, 0, 14, 8, 30 };
	uint8_t none[7] = { 0 };
	uint8_t flags;
	const uint8_t *contents;
	unsigned int i;

	CHECK_EQ(request(0x50, OMCI_MT_SYNC_TIME, 256, 0, time, 7, true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	CHECK_EQ(contents[1], 0);
	CHECK_EQ(omci.pm.interval_start, mock.now - (7 * 60 + 30) * 1000);

	for (i = 0; i < ARRAY_SIZE(bad_times); i++) {
		CHECK_EQ(request(0x58 + i, OMCI_MT_SYNC_TIME, 256, 0,
				 bad_times[i], 7, true), 1);
		CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);
		CHECK_EQ(omci.pm.interval_start,
			 mock.now - (7 * 60 + 30) * 1000);
	}
	CHECK_EQ(request(0x5f, OMCI_MT_SYNC_TIME, 256, 0, no_date, 7, true),
		 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(omci.pm.interval_start, mock.now - (8 * 60 + 30) * 1000);

	CHECK_EQ(request(0x51, OMCI_MT_SYNC_TIME, 256, 0, none, 7, true), 1);
	CHECK_EQ(reply_contents()[1], 0);
	CHECK_EQ(omci.pm.interval_start, mock.now);

	flags = 3;
	CHECK_EQ(request(0x54, OMCI_MT_REBOOT, 256, 0, &flags, 1, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);
	CHECK_EQ(request_ext(0x55, OMCI_MT_REBOOT, 256, 0, &flags, 1), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);
	CHECK_EQ(mock.reboots, 0);

	CHECK_EQ(request(0x52, OMCI_MT_REBOOT, 256, 0, none, 1, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(mock.reboots, 1);
	CHECK_EQ(mock.reboot_tx, 1);
	CHECK_EQ(request_ext(0x56, OMCI_MT_REBOOT, 256, 0, NULL, 0), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	flags = 1;
	CHECK_EQ(request(0x57, OMCI_MT_REBOOT, 256, 0, &flags, 1, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);

	CHECK_EQ(request(0x53, OMCI_MT_TEST, 256, 0, none, 1, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_NOT_SUPPORTED);
}

/**
 * test_extended - a create and a Get in the extended message set
 *
 * The answers are extended; the Get answers the values of both attributes
 * asked for. The OMCC going down forgets that the OLT used the extended
 * set.
 */
static void test_extended(void)
{
	uint8_t create[14] = {
		0x09, 0x03, 0x80, 0x01, 0x03, 0x80, 0x01, 0, 0, 0, 0, 0, 0, 0
	};
	uint8_t get[2] = { 0xc0, 0x00 };
	const uint8_t *pdu, *contents;

	CHECK_EQ(request_ext(0x60, OMCI_MT_CREATE, 268, 2, create,
			     sizeof(create)), 1);
	pdu = last_tx();
	CHECK_EQ(pdu[3], OMCI_DEVID_EXTENDED);
	CHECK_EQ(omci_get_u16(pdu + 8), 1);
	CHECK_EQ(pdu[10], OMCI_RESULT_OK);
	CHECK(omci.extended_seen);

	CHECK_EQ(request_ext(0x61, OMCI_MT_GET, 268, 2, get, sizeof(get)), 1);
	pdu = last_tx();
	contents = pdu + OMCI_EXTENDED_HEADER;
	CHECK_EQ(omci_get_u16(pdu + 8), 1 + 2 + 4 + 4);
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	CHECK_EQ(omci_get_u16(contents + 1), 0xc000);
	CHECK_EQ(omci_get_u16(contents + 3), 0);
	CHECK_EQ(omci_get_u16(contents + 5), 0);
	CHECK_EQ(omci_get_u16(contents + 7), 0x0903);
	CHECK_EQ(omci_get_u16(contents + 9), 0x8001);

	omci_omcc_set(&omci, false);
	CHECK(!omci.extended_seen);
	omci_omcc_set(&omci, true);
}

/**
 * test_notify_session - no extended alarm at the start of a new session
 *
 * An alarm queued after an extended request leaves in the baseline
 * format once the OMCC went down and up (ITU-T G.988 clause 11.1).
 */
static void test_notify_session(void)
{
	struct mib_inst *ani = mib_inst_find(&omci.mib, ME_CLASS_ANI_G, 0x8001);
	uint8_t unlock[3] = { 0x02, 0x00, 0 };
	const uint8_t *pdu;

	CHECK_EQ(request_ext(0x0f00, OMCI_MT_SET, ME_CLASS_ONU_G, 0, unlock,
			     sizeof(unlock)), 1);
	CHECK(omci.extended_seen);
	omci_alarm_set(&omci, ani, 0, true);
	omci_omcc_set(&omci, false);
	tx_clear();
	omci_omcc_set(&omci, true);
	CHECK_EQ(mock.tx_count, 1);
	pdu = last_tx();
	CHECK_EQ(pdu[2], OMCI_MT_ALARM);
	CHECK_EQ(pdu[3], OMCI_DEVID_BASELINE);
	CHECK_EQ(mock.tx_len[0], OMCI_BASELINE_LEN);

	omci_alarm_set(&omci, ani, 0, false);
	CHECK_EQ(omci_flush(&omci), 0);
}

/**
 * queue_drain - send every queued notification, whatever the mock holds
 *
 * The mock keeps TX_MAX PDUs, so the queue is flushed in rounds.
 */
static void queue_drain(void)
{
	do
		tx_clear();
	while (omci_flush(&omci));
}

/**
 * test_result_format - a test result keeps the format of its test command
 *
 * An extended test result goes out extended with all of its contents,
 * also while no extended message counts for the notifications of the
 * session. At the end of its session a test result of either format is
 * dropped. Contents larger than the format are refused (ITU-T G.988
 * clauses 11.1, A.2.39 and A.3.39).
 */
static void test_result_format(void)
{
	uint64_t dropped = omci.stats.notify_dropped;
	uint8_t contents[OMCI_BASELINE_CONTENTS + 8];
	unsigned int i;

	for (i = 0; i < sizeof(contents); i++)
		contents[i] = i + 1;
	queue_drain();
	omci_omcc_set(&omci, false);
	omci_omcc_set(&omci, true);
	CHECK(!omci.extended_seen);

	CHECK_EQ(omci_test_result(&omci, ME_CLASS_ANI_G, 0x8001, 0x0e10, true,
				  contents, sizeof(contents)), 0);
	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 1);
	CHECK_EQ(last_tx()[2], OMCI_MT_TEST_RESULT);
	CHECK_EQ(last_tx()[3], OMCI_DEVID_EXTENDED);
	CHECK_EQ(omci_get_u16(last_tx()), 0x0e10);
	CHECK_EQ(omci_get_u16(last_tx() + 8), sizeof(contents));
	CHECK_MEM(reply_contents(), contents, sizeof(contents));

	CHECK_EQ(omci_test_result(&omci, ME_CLASS_ANI_G, 0x8001, 0x0e11, true,
				  contents, sizeof(contents)), 0);
	CHECK_EQ(omci_test_result(&omci, ME_CLASS_ONU_G, 0, 0x0e12, false,
				  contents, OMCI_BASELINE_CONTENTS), 0);
	omci_omcc_set(&omci, false);
	CHECK_EQ(omci.notify_count, 0);
	CHECK_EQ(omci.stats.notify_dropped, dropped + 2);
	tx_clear();
	omci_omcc_set(&omci, true);
	CHECK_EQ(mock.tx_count, 0);

	CHECK_EQ(omci_test_result(&omci, ME_CLASS_ONU_G, 0, 0x0e12, false,
				  contents, OMCI_BASELINE_CONTENTS), 0);
	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 1);
	CHECK_EQ(last_tx()[3], OMCI_DEVID_BASELINE);
	CHECK_EQ(omci_get_u16(last_tx()), 0x0e12);
	CHECK_MEM(reply_contents(), contents, OMCI_BASELINE_CONTENTS);

	CHECK_EQ(omci_test_result(&omci, ME_CLASS_ONU_G, 0, 0x0e13, false,
				  contents, OMCI_BASELINE_CONTENTS + 1), -1);
	CHECK_EQ(omci.notify_count, 0);
}

/**
 * test_alarm_dropped - an alarm the full queue refuses takes no sequence
 * number
 *
 * Attribute value changes raised while the OMCC is down fill the queue;
 * the next alarm that is sent takes the next sequence number (ITU-T G.988
 * clause A.1.4.1).
 */
static void test_alarm_dropped(void)
{
	struct mib_inst *onu = mib_inst_find(&omci.mib, ME_CLASS_ONU_G, 0);
	struct mib_inst *ani = mib_inst_find(&omci.mib, ME_CLASS_ANI_G, 0x8001);
	uint64_t dropped = omci.stats.notify_dropped;
	uint8_t seq = omci.alarm_seq;
	unsigned int i;

	CHECK(seq < 254);
	omci_omcc_set(&omci, false);
	for (i = 0; i < OMCI_NOTIFY_QUEUE_MAX + 6; i++)
		omci_avc(&omci, onu, 8);
	CHECK_EQ(omci.notify_count, OMCI_NOTIFY_QUEUE_MAX);
	omci_alarm_set(&omci, ani, 1, true);
	CHECK_EQ(omci.stats.notify_dropped, dropped + 7);
	omci_omcc_set(&omci, true);
	queue_drain();
	CHECK_EQ(omci.alarm_seq, seq);

	tx_clear();
	omci_alarm_set(&omci, ani, 2, true);
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 1);
	CHECK_EQ(last_tx()[2], OMCI_MT_ALARM);
	CHECK_EQ(last_tx()[OMCI_BASELINE_HEADER + 31], seq + 1);

	omci_alarms_clear(&omci, ani);
	queue_drain();
}

static void test_notify_requeue(void)
{
	struct mib_inst *onu = mib_inst_find(&omci.mib, ME_CLASS_ONU_G, 0);
	struct mib_inst *ani = mib_inst_find(&omci.mib, ME_CLASS_ANI_G, 0x8001);
	uint64_t dropped;
	uint8_t seq;
	unsigned int i;

	queue_drain();
	omci_omcc_set(&omci, false);
	for (i = 0; i < OMCI_NOTIFY_QUEUE_MAX + 2; i++)
		omci_avc(&omci, onu, 8);
	omci_alarm_set(&omci, ani, 1, true);
	omci_alarm_set(&omci, ani, 2, true);
	CHECK(ani->alarm_pending);
	CHECK_EQ(onu->avc_pending, ME_ATTR_MASK(8));
	dropped = omci.stats.notify_dropped;
	seq = omci.alarm_seq;
	omci_poll(&omci);
	CHECK_EQ(omci.notify_count, OMCI_NOTIFY_QUEUE_MAX);
	CHECK_EQ(omci.stats.notify_dropped, dropped);
	CHECK_EQ(omci.alarm_seq, seq);
	CHECK(ani->alarm_pending);

	omci_omcc_set(&omci, true);
	queue_drain();
	tx_clear();
	omci_poll(&omci);
	CHECK(!ani->alarm_pending);
	CHECK_EQ(onu->avc_pending, 0);
	CHECK_EQ(omci.notify_count, 0);
	CHECK_EQ(mock.tx_count, 2);
	CHECK_EQ(mock.tx[0][2], OMCI_MT_AVC);
	CHECK_EQ(omci_get_u16(mock.tx[0] + 4), ME_CLASS_ONU_G);
	CHECK_EQ(last_tx()[2], OMCI_MT_ALARM);
	CHECK_EQ(omci_get_u16(last_tx() + 4), ME_CLASS_ANI_G);
	CHECK_EQ(last_tx()[OMCI_BASELINE_HEADER], 0x60);
	CHECK_EQ(last_tx()[OMCI_BASELINE_HEADER + 31], seq + 1);
	CHECK_EQ(omci.stats.notify_dropped, dropped);

	omci_alarms_clear(&omci, ani);
	queue_drain();
}

/**
 * onu_g_admin_set - lock or unlock ONU-G through a Set
 * @tci: the TCI of the Set
 * @state: 1 to lock, 0 to unlock
 */
static void onu_g_admin_set(uint16_t tci, uint8_t state)
{
	uint8_t set[3] = { 0x02, 0x00, state };

	CHECK_EQ(request(tci, OMCI_MT_SET, ME_CLASS_ONU_G, 0, set, sizeof(set),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
}

/**
 * test_onu_g_unlock - the unlock of ONU-G sends alarms held on others
 *
 * A locked ONU-G suppresses the ANI-G alarm; the unlock sends it. A
 * second unlock of the unlocked ONU-G sends nothing again.
 */
static void test_onu_g_unlock(void)
{
	struct mib_inst *ani = mib_inst_find(&omci.mib, ME_CLASS_ANI_G, 0x8001);

	queue_drain();
	onu_g_admin_set(0x0f10, 1);
	omci_alarm_set(&omci, ani, 4, true);
	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 0);

	onu_g_admin_set(0x0f11, 0);
	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 1);
	CHECK_EQ(last_tx()[2], OMCI_MT_ALARM);
	CHECK_EQ(omci_get_u16(last_tx() + 4), ME_CLASS_ANI_G);
	CHECK_EQ(last_tx()[OMCI_BASELINE_HEADER], 0x08);

	onu_g_admin_set(0x0f12, 0);
	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 0);

	omci_alarm_set(&omci, ani, 4, false);
	queue_drain();
}

/**
 * test_rx_counts - the receive counters by message format
 *
 * Baseline and extended requests count apart; a repeated TCI counts too.
 * A bad PDU and a request while the OMCC is down count only in the total.
 */
static void test_rx_counts(void)
{
	uint8_t bad[OMCI_BASELINE_LEN] = {
		0, 0xc4, OMCI_MT_GET | OMCI_MT_AR, 0x0c
	};
	uint8_t get[2] = { 0x80, 0x00 };
	uint64_t baseline = omci.stats.rx_baseline;
	uint64_t extended = omci.stats.rx_extended;
	uint64_t rx = omci.stats.rx;

	CHECK_EQ(request(0xc0, OMCI_MT_GET, ME_CLASS_ONU_G, 0, get, 2, true),
		 1);
	CHECK_EQ(request(0xc1, OMCI_MT_GET, ME_CLASS_ONU_G, 0, get, 2, true),
		 1);
	CHECK_EQ(request(0xc1, OMCI_MT_GET, ME_CLASS_ONU_G, 0, get, 2, true),
		 1);
	CHECK_EQ(omci.stats.rx_baseline, baseline + 3);
	CHECK_EQ(omci.stats.rx_extended, extended);

	CHECK_EQ(request_ext(0xc2, OMCI_MT_GET, ME_CLASS_ONU_G, 0, get, 2), 1);
	CHECK_EQ(omci.stats.rx_baseline, baseline + 3);
	CHECK_EQ(omci.stats.rx_extended, extended + 1);

	CHECK_EQ(omci_rx(&omci, bad, sizeof(bad)), -1);
	omci_omcc_set(&omci, false);
	CHECK_EQ(request(0xc3, OMCI_MT_GET, ME_CLASS_ONU_G, 0, get, 2, true),
		 0);
	omci_omcc_set(&omci, true);
	CHECK_EQ(omci.stats.rx, rx + 6);
	CHECK_EQ(omci.stats.rx_baseline, baseline + 3);
	CHECK_EQ(omci.stats.rx_extended, extended + 1);
}

/**
 * tca_attr - the counter of a threshold crossing alert
 * @class_id: the PM class
 * @alarm: the TCA number
 *
 * Return: the attribute number, or 0 when the class has no such TCA.
 */
static unsigned int tca_attr(uint16_t class_id, unsigned int alarm)
{
	const struct me_class *cls = me_class_find(class_id);
	unsigned int i;

	for (i = 0; cls && i < cls->n_tcas; i++)
		if (cls->tcas[i].n == alarm)
			return cls->tcas[i].attr;
	return 0;
}

/**
 * test_tca_attrs - each TCA names a counter of its class
 *
 * Every TCA of the class table points at a counter attribute of its class.
 * A sample of the classes pins the counter of one TCA each.
 */
static void test_tca_attrs(void)
{
	unsigned int i, j;

	for (i = 0; i < me_class_count; i++) {
		const struct me_class *cls = &me_classes[i];

		for (j = 0; j < cls->n_tcas; j++) {
			CHECK(cls->tcas[j].attr >= PM_COUNTER_FIRST);
			CHECK(cls->tcas[j].attr <= cls->n_attrs);
		}
	}
	CHECK_EQ(tca_attr(24, 13), 16);
	CHECK_EQ(tca_attr(51, 0), 3);
	CHECK_EQ(tca_attr(52, 1), 4);
	CHECK_EQ(tca_attr(52, 4), 7);
	CHECK_EQ(tca_attr(135, 3), 5);
	CHECK_EQ(tca_attr(296, 1), 8);
	CHECK_EQ(tca_attr(312, 4), 7);
	CHECK_EQ(tca_attr(321, 1), 8);
	CHECK_EQ(tca_attr(322, 3), 10);
	CHECK_EQ(tca_attr(334, 2), 8);
	CHECK_EQ(tca_attr(341, 1), 7);
	CHECK_EQ(tca_attr(344, 3), 5);
	CHECK_EQ(tca_attr(344, 4), 8);
	CHECK_EQ(tca_attr(344, 5), 9);
	CHECK_EQ(tca_attr(344, 6), 10);
	CHECK_EQ(tca_attr(425, 4), 10);
	CHECK_EQ(tca_attr(453, 4), 7);
}

/**
 * test_tc_pm_classes - the XG-PON TC and management PM classes
 *
 * ME 344, ME 345 and ME 346 have their attribute count, are classical PM,
 * can be created, read and deleted. The sizes, the mandatory flags and the
 * TCAs match the class definitions.
 */
static void test_tc_pm_classes(void)
{
	static const uint16_t classes[] = { 344, 345, 346 };
	static const uint8_t n_attrs[] = { 15, 16, 8 };
	uint8_t pm_create[2] = { 0x12, 0x34 };
	uint8_t get_pointer[2] = { 0x40, 0x00 };
	const struct me_class *cls;
	const uint8_t *contents;
	unsigned int i, n;

	for (i = 0; i < ARRAY_SIZE(classes); i++) {
		cls = me_class_find(classes[i]);
		CHECK(cls);
		if (!cls)
			continue;
		CHECK_EQ(cls->n_attrs, n_attrs[i]);
		CHECK_EQ(cls->pm, ME_PM_CLASSICAL);
		CHECK(cls->actions & ME_ACT_CREATE);
		CHECK(cls->optional_actions & ME_ACT_GET_CURRENT_DATA);
		for (n = PM_COUNTER_FIRST; n <= cls->n_attrs; n++)
			CHECK_EQ(me_class_attr(cls, n)->access, ME_ACCESS_R);

		CHECK_EQ(request(0x90 + i, OMCI_MT_CREATE, classes[i], 0x8001,
				 pm_create, sizeof(pm_create), true), 1);
		CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
		CHECK_EQ(request(0x98 + i, OMCI_MT_GET, classes[i], 0x8001,
				 get_pointer, 2, true), 1);
		contents = reply_contents();
		CHECK_EQ(contents[0], OMCI_RESULT_OK);
		CHECK_EQ(omci_get_u16(contents + 3), 0x1234);
		CHECK_EQ(request(0xa0 + i, OMCI_MT_DELETE, classes[i], 0x8001,
				 NULL, 0, true), 1);
		CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	}

	cls = me_class_find(344);
	CHECK_EQ(me_class_attr(cls, 11)->size, 8);
	CHECK_EQ(me_class_attr(cls, 12)->size, 8);
	CHECK(me_class_attr(cls, 6)->flags & ME_ATTR_MANDATORY);
	CHECK(!(me_class_attr(cls, 3)->flags & ME_ATTR_MANDATORY));
	CHECK_EQ(cls->n_tcas, 6);

	cls = me_class_find(345);
	if (!cls)
		return;
	CHECK_EQ(me_class_attr(cls, 16)->size, 4);
	CHECK(me_class_attr(cls, 6)->flags & ME_ATTR_MANDATORY);
	CHECK(!(me_class_attr(cls, 13)->flags & ME_ATTR_MANDATORY));
	CHECK_EQ(cls->n_tcas, 2);
	CHECK_EQ(tca_attr(345, 1), 3);
	CHECK_EQ(tca_attr(345, 2), 16);

	cls = me_class_find(346);
	if (!cls)
		return;
	CHECK_EQ(cls->n_tcas, 0);
	CHECK(!(me_class_attr(cls, 3)->flags & ME_ATTR_MANDATORY));
}

/**
 * test_pm - classical PM of GEM port PM history data (ME 341)
 *
 * A sample runs every PM_SAMPLE_MS. Get current data answers the counts
 * since the interval began; the history holds the last interval. A count
 * above the threshold of ME 273 raises TCA 1 with the next sample. The end
 * of the interval clears the TCA and moves the history.
 */
static void test_pm(void)
{
	uint8_t threshold[28] = { 0, 0, 0, 5 };
	uint8_t pm_create[2] = { 0, 1 };
	uint8_t get_current[2] = { 0x3c, 0x00 };
	uint8_t get_history[2] = { 0xbc, 0x00 };
	const uint8_t *contents, *pdu;
	unsigned int begins, ends;
	uint8_t end;

	begins = mock.sample_begins;
	ends = mock.sample_ends;
	mock.now += PM_SAMPLE_MS + 1;
	omci_poll(&omci);
	CHECK_EQ(mock.sample_begins, begins + 1);
	CHECK_EQ(mock.sample_ends, ends + 1);
	CHECK_EQ(mock.sample_reads, 0);
	mock.now += PM_SAMPLE_MS - 1;
	omci_poll(&omci);
	CHECK_EQ(mock.sample_begins, begins + 1);

	CHECK_EQ(request(0x80, OMCI_MT_CREATE, 273, 1, threshold,
			 sizeof(threshold), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(request(0x81, OMCI_MT_CREATE, 341, 2, pm_create,
			 sizeof(pm_create), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);

	mock.gem_source = true;
	mock.gem_counters[3] = 1000;
	mock.gem_counters[4] = 2000;
	mock.gem_counters[5] = 300000;
	mock.gem_counters[6] = 400000;
	mock.now += PM_SAMPLE_MS + 1;
	omci_poll(&omci);
	CHECK_EQ(mock.sample_begins, begins + 2);
	CHECK_EQ(mock.sample_ends, ends + 2);
	CHECK_EQ(mock.sample_reads, 1);
	CHECK(!mock.sampling);
	mock.gem_counters[3] = 1010;
	mock.gem_counters[4] = 2020;
	mock.gem_counters[5] = 300030;
	mock.gem_counters[6] = 400040;

	CHECK_EQ(request(0x82, OMCI_MT_GET_CURRENT_DATA, 341, 2, get_current, 2,
			 true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	CHECK_EQ(omci_get_u16(contents + 1), 0x3c00);
	CHECK_EQ(omci_get_u32(contents + 3), 10);
	CHECK_EQ(omci_get_u32(contents + 7), 20);
	CHECK_EQ(omci_get_u64(contents + 11), 30);
	CHECK_EQ(omci_get_u64(contents + 19), 40);

	CHECK_EQ(request(0x83, OMCI_MT_GET, 341, 2, get_history, 2, true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	CHECK_EQ(contents[3], omci.pm.interval_end_time);
	CHECK_EQ(omci_get_u32(contents + 4), 0);

	tx_clear();
	mock.now += PM_SAMPLE_MS + 1;
	omci_poll(&omci);
	CHECK_EQ(mock.tx_count, 0);
	CHECK(!omci_alarm_get(mib_inst_find(&omci.mib, 341, 2), 1));

	tx_clear();
	mock.gem_counters[7] = 6;
	mock.now += PM_SAMPLE_MS + 1;
	omci_poll(&omci);
	CHECK_EQ(mock.tx_count, 1);
	pdu = last_tx();
	CHECK_EQ(pdu[2], OMCI_MT_ALARM);
	CHECK_EQ(omci_get_u16(pdu + 4), 341);
	CHECK_EQ(omci_get_u16(pdu + 6), 2);
	CHECK_EQ(pdu[OMCI_BASELINE_HEADER], 0x40);

	end = omci.pm.interval_end_time;
	tx_clear();
	mock.now += PM_INTERVAL_MS;
	omci_poll(&omci);
	CHECK_EQ(omci.pm.interval_end_time, end + 1);
	CHECK_EQ(mock.tx_count, 1);
	CHECK_EQ(last_tx()[OMCI_BASELINE_HEADER], 0);

	CHECK_EQ(request(0x84, OMCI_MT_GET, 341, 2, get_history, 2, true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	CHECK_EQ(contents[3], end + 1);
	CHECK_EQ(omci_get_u32(contents + 4), 10);
	CHECK_EQ(omci_get_u32(contents + 8), 20);
	CHECK_EQ(omci_get_u64(contents + 12), 30);
	CHECK_EQ(omci_get_u64(contents + 20), 40);

	CHECK_EQ(request(0x85, OMCI_MT_DELETE, 341, 2, NULL, 0, true), 1);
	CHECK_EQ(request(0x86, OMCI_MT_DELETE, 273, 1, NULL, 0, true), 1);
	mock.gem_source = false;
}

/**
 * absent_check - check a Get answer with absent counters
 * @contents: the answer
 * @tx_frames: the expected transmitted GEM frames
 * @rx_bytes: the expected received payload bytes
 * @tx_bytes: the expected transmitted payload bytes
 *
 * The answer is attributes failed: the absent optional counter is in the
 * optional attribute mask, the absent mandatory counter in the attribute
 * execution mask.
 */
static void absent_check(const uint8_t *contents, uint32_t tx_frames,
			 uint64_t rx_bytes, uint64_t tx_bytes)
{
	CHECK_EQ(contents[0], OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(omci_get_u16(contents + 1), GEM_PM_KEPT);
	CHECK_EQ(omci_get_u32(contents + 3), tx_frames);
	CHECK_EQ(omci_get_u64(contents + 7), rx_bytes);
	CHECK_EQ(omci_get_u64(contents + 15), tx_bytes);
	CHECK_EQ(omci_get_u16(contents + GET_OPT_MASK), GEM_PM_ABSENT_OPTIONAL);
	CHECK_EQ(omci_get_u16(contents + GET_EXEC_MASK),
		 GEM_PM_ABSENT_MANDATORY);
}

/**
 * test_pm_absent - PM counters the source cannot read
 *
 * The absent counters are reported in the attribute masks of Get and get
 * current data, in both formats. Once the source reads them they count
 * from 0. Attribute 7 of ME 341 stays refused, because it is not supported.
 */
static void test_pm_absent(void)
{
	uint8_t threshold[28] = { 0, 0, 0, 5 };
	uint8_t pm_create[2] = { 0, 1 };
	uint8_t counters[2] = { GEM_PM_COUNTERS >> 8, GEM_PM_COUNTERS & 0xff };
	uint8_t was_absent[2] = {
		(GEM_PM_ABSENT_MANDATORY | GEM_PM_ABSENT_OPTIONAL) >> 8, 0
	};
	const uint8_t *contents;

	memset(mock.gem_counters, 0, sizeof(mock.gem_counters));
	mock.gem_counters[3] = 1000;
	mock.gem_counters[5] = 300000;
	mock.gem_counters[6] = 400000;
	mock.gem_absent = GEM_PM_ABSENT_MANDATORY | GEM_PM_ABSENT_OPTIONAL;
	mock.gem_source = true;
	CHECK_EQ(request(0xb0, OMCI_MT_CREATE, 273, 1, threshold,
			 sizeof(threshold), true), 1);
	CHECK_EQ(request(0xb1, OMCI_MT_CREATE, 341, 3, pm_create,
			 sizeof(pm_create), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);

	CHECK_EQ(request(0xb2, OMCI_MT_GET, 341, 3, counters, 2, true), 1);
	absent_check(reply_contents(), 0, 0, 0);

	mock.gem_counters[3] = 1010;
	mock.gem_counters[5] = 300030;
	mock.gem_counters[6] = 400040;
	CHECK_EQ(request(0xb3, OMCI_MT_GET_CURRENT_DATA, 341, 3, counters, 2,
			 true), 1);
	absent_check(reply_contents(), 10, 30, 40);

	tx_clear();
	mock.now += PM_INTERVAL_MS;
	omci_poll(&omci);
	CHECK_EQ(mock.tx_count, 0);
	CHECK_EQ(request(0xb4, OMCI_MT_GET, 341, 3, counters, 2, true), 1);
	absent_check(reply_contents(), 10, 30, 40);

	CHECK_EQ(request_ext(0xb5, OMCI_MT_GET, 341, 3, counters, 2), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(omci_get_u16(contents + 1), GEM_PM_KEPT);
	CHECK_EQ(omci_get_u16(contents + GET_EXT_OPT_MASK),
		 GEM_PM_ABSENT_OPTIONAL);
	CHECK_EQ(omci_get_u16(contents + GET_EXT_EXEC_MASK),
		 GEM_PM_ABSENT_MANDATORY);
	CHECK_EQ(omci_get_u32(contents + GET_EXT_VALUES), 10);
	CHECK_EQ(request_ext(0xb6, OMCI_MT_GET_CURRENT_DATA, 341, 3, counters,
			     2), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(omci_get_u16(contents + GET_EXT_OPT_MASK),
		 GEM_PM_ABSENT_OPTIONAL);
	CHECK_EQ(omci_get_u16(contents + GET_EXT_EXEC_MASK),
		 GEM_PM_ABSENT_MANDATORY);
	omci_omcc_set(&omci, false);
	omci_omcc_set(&omci, true);

	mock.gem_absent = 0;
	mock.gem_counters[4] = 2000;
	mock.gem_counters[7] = 100;
	CHECK_EQ(request(0xb7, OMCI_MT_GET_CURRENT_DATA, 341, 3, was_absent, 2,
			 true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(omci_get_u16(contents + 1), GEM_PM_ABSENT_MANDATORY);
	CHECK_EQ(omci_get_u32(contents + 3), 0);
	CHECK_EQ(omci_get_u16(contents + GET_OPT_MASK), GEM_PM_ABSENT_OPTIONAL);
	CHECK_EQ(omci_get_u16(contents + GET_EXEC_MASK), 0);
	CHECK(!omci_alarm_get(mib_inst_find(&omci.mib, 341, 3), 1));
	mock.gem_counters[4] = 2005;
	mock.gem_counters[7] = 103;
	CHECK_EQ(request(0xbb, OMCI_MT_GET_CURRENT_DATA, 341, 3, was_absent, 2,
			 true), 1);
	contents = reply_contents();
	CHECK_EQ(omci_get_u32(contents + 3), 5);
	CHECK_EQ(request(0xb8, OMCI_MT_GET, 341, 3, counters, 2, true), 1);
	absent_check(reply_contents(), 10, 30, 40);

	CHECK_EQ(request(0xb9, OMCI_MT_DELETE, 341, 3, NULL, 0, true), 1);
	CHECK_EQ(request(0xba, OMCI_MT_DELETE, 273, 1, NULL, 0, true), 1);
	mock.gem_source = false;
}

/**
 * ext_pm_block - fill the control block of an extended PM instance
 * @block: the PM_CONTROL_BLOCK_LEN bytes
 * @threshold: the threshold data pointer
 * @fields: the control fields
 *
 * The parent is PPTP Ethernet UNI PM_PARENT_INSTANCE; the other fields are 0.
 */
static void ext_pm_block(uint8_t *block, uint16_t threshold, uint16_t fields)
{
	memset(block, 0, PM_CONTROL_BLOCK_LEN);
	omci_set_u16(block + PM_CONTROL_THRESHOLD, threshold);
	omci_set_u16(block + PM_CONTROL_PARENT_CLASS, ME_CLASS_PPTP_ETH_UNI);
	omci_set_u16(block + PM_CONTROL_PARENT_INST, PM_PARENT_INSTANCE);
	omci_set_u16(block + PM_CONTROL_FIELDS, fields);
}

/**
 * ext_pm_set - write the control block of an extended PM instance
 * @tci: the transaction id
 * @class_id: the PM class
 * @instance: the PM instance
 * @block: the PM_CONTROL_BLOCK_LEN bytes
 */
static void ext_pm_set(uint16_t tci, uint16_t class_id, uint16_t instance,
		       const uint8_t *block)
{
	uint8_t set[2 + PM_CONTROL_BLOCK_LEN] = { 0x40, 0x00 };

	memcpy(set + 2, block, PM_CONTROL_BLOCK_LEN);
	CHECK_EQ(request(tci, OMCI_MT_SET, class_id, instance, set, sizeof(set),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
}

/**
 * ext_pm_field_get - read one field of an extended PM control block
 * @tci: the transaction id
 * @class_id: the PM class
 * @instance: the PM instance
 * @field: the offset of the field, PM_CONTROL_*
 *
 * Return: the 2-byte field.
 */
static uint16_t ext_pm_field_get(uint16_t tci, uint16_t class_id,
				 uint16_t instance, unsigned int field)
{
	uint8_t get[2] = { 0x40, 0x00 };
	const uint8_t *contents;

	CHECK_EQ(request(tci, OMCI_MT_GET, class_id, instance, get, sizeof(get),
			 true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	return omci_get_u16(contents + 3 + field);
}

/**
 * two_counters_check - check attributes 3 and 4 of the current bin of ME 334
 * @tci: the transaction id
 * @instance: the PM instance
 * @first: the expected attribute 3
 * @second: the expected attribute 4
 */
static void two_counters_check(uint16_t tci, uint16_t instance, uint32_t first,
			       uint32_t second)
{
	uint8_t get[2] = { 0x30, 0x00 };
	const uint8_t *contents;

	CHECK_EQ(request(tci, OMCI_MT_GET_CURRENT_DATA, 334, instance, get,
			 sizeof(get), true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	CHECK_EQ(omci_get_u32(contents + 3), first);
	CHECK_EQ(omci_get_u32(contents + 7), second);
}

/**
 * first_counter_get - read attribute 3 of a PM instance
 * @tci: the transaction id
 * @mt: OMCI_MT_GET for the history, OMCI_MT_GET_CURRENT_DATA for the
 *	current bin
 * @class_id: the PM class
 * @instance: the PM instance
 *
 * Return: the 4-byte value.
 */
static uint32_t first_counter_get(uint16_t tci, uint8_t mt, uint16_t class_id,
				  uint16_t instance)
{
	uint8_t get[2];
	const uint8_t *contents;

	omci_set_u16(get, PM_GET_FIRST_COUNTER);
	CHECK_EQ(request(tci, mt, class_id, instance, get, sizeof(get), true),
		 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	return omci_get_u32(contents + 3);
}

/**
 * pm_sample_take - advance the clock past one PM sample and run the timers
 */
static void pm_sample_take(void)
{
	mock.now += PM_SAMPLE_MS + 1;
	omci_poll(&omci);
}

/**
 * tca_sent_check - check that one TCA notification went out
 * @class_id: the PM class it names
 * @bitmap: the first byte of its alarm bitmap
 */
static void tca_sent_check(uint16_t class_id, uint8_t bitmap)
{
	const uint8_t *pdu = last_tx();

	CHECK_EQ(mock.tx_count, 1);
	CHECK(pdu);
	if (!pdu)
		return;
	CHECK_EQ(pdu[2], OMCI_MT_ALARM);
	CHECK_EQ(omci_get_u16(pdu + 4), class_id);
	CHECK_EQ(pdu[OMCI_BASELINE_HEADER], bitmap);
}

/**
 * test_pm_boundary - no event is lost between an interval end and a sample
 */
static void test_pm_boundary(void)
{
	uint8_t pm_create[2] = { PM_NULL_POINTER >> 8, PM_NULL_POINTER & 0xff };
	uint16_t tci = 0x0d00;

	memset(mock.gem_counters, 0, sizeof(mock.gem_counters));
	mock.gem_source = true;
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, 341, 0x20, pm_create,
			 sizeof(pm_create), true), 1);
	omci.pm.last_sample = 0;
	omci_poll(&omci);
	omci.pm.interval_start = mock.now - PM_INTERVAL_MS + 5000;

	mock.gem_counters[3] = 5;
	mock.now += 5000;
	omci_poll(&omci);
	CHECK_EQ(first_counter_get(tci++, OMCI_MT_GET, 341, 0x20), 5);
	mock.gem_counters[3] = 12;
	mock.now += 2000;
	omci_poll(&omci);
	mock.now += 3000;
	omci_poll(&omci);
	mock.gem_counters[3] = 20;
	mock.now = omci.pm.interval_start + PM_INTERVAL_MS;
	omci_poll(&omci);
	CHECK_EQ(first_counter_get(tci++, OMCI_MT_GET, 341, 0x20), 15);

	CHECK_EQ(request(tci++, OMCI_MT_DELETE, 341, 0x20, NULL, 0, true), 1);
	mock.gem_source = false;
}

/**
 * test_pm_create - the events after a create count before the first tick
 */
static void test_pm_create(void)
{
	uint8_t pm_create[2] = { PM_NULL_POINTER >> 8, PM_NULL_POINTER & 0xff };
	uint16_t tci = 0x0d08;

	memset(mock.gem_counters, 0, sizeof(mock.gem_counters));
	mock.gem_counters[3] = 100;
	mock.gem_source = true;
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, 341, 0x22, pm_create,
			 sizeof(pm_create), true), 1);
	mock.gem_counters[3] = 107;
	CHECK_EQ(first_counter_get(tci++, OMCI_MT_GET_CURRENT_DATA, 341, 0x22),
		 7);

	CHECK_EQ(request(tci++, OMCI_MT_DELETE, 341, 0x22, NULL, 0, true), 1);
	mock.gem_source = false;
}

/**
 * test_pm_saturation - an interval mode counter stays at its maximum
 */
static void test_pm_saturation(void)
{
	uint8_t pm_create[2] = { PM_NULL_POINTER >> 8, PM_NULL_POINTER & 0xff };
	uint16_t tci = 0x0d70;

	memset(mock.gem_counters, 0, sizeof(mock.gem_counters));
	mock.gem_source = true;
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, 341, 0x28, pm_create,
			 sizeof(pm_create), true), 1);
	omci.pm.interval_start = mock.now;
	mock.gem_counters[3] += 0x100000005ull;
	pm_sample_take();
	mock.gem_counters[3] += 7;
	CHECK_EQ(first_counter_get(tci++, OMCI_MT_GET_CURRENT_DATA, 341, 0x28),
		 0xffffffffu);

	CHECK_EQ(request(tci++, OMCI_MT_DELETE, 341, 0x28, NULL, 0, true), 1);
	mock.gem_source = false;
}

/**
 * test_threshold_64_default - a new ME 426 holds all 1s
 */
static void test_threshold_64_default(void)
{
	uint8_t get[2] = { 0x80, 0x04 };
	const uint8_t *contents;
	uint16_t tci = 0x0d0c;

	CHECK_EQ(request(tci++, OMCI_MT_CREATE, ME_CLASS_THRESHOLD_64, 3, NULL,
			 0, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(request(tci++, OMCI_MT_GET, ME_CLASS_THRESHOLD_64, 3, get,
			 sizeof(get), true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	CHECK_EQ(omci_get_u64(contents + 3), UINT64_MAX);
	CHECK_EQ(omci_get_u64(contents + 11), UINT64_MAX);
	CHECK_EQ(request(tci++, OMCI_MT_DELETE, ME_CLASS_THRESHOLD_64, 3, NULL,
			 0, true), 1);
}

/**
 * test_pm_accum_disable - global clear at create and at set, global and
 * per-counter disable
 */
static void test_pm_accum_disable(void)
{
	uint8_t block[PM_CONTROL_BLOCK_LEN];
	uint16_t tci = 0x0d20;

	memset(mock.gem_counters, 0, sizeof(mock.gem_counters));
	mock.gem_source = true;
	ext_pm_block(block, PM_NULL_POINTER, 0);
	omci_set_u16(block + PM_CONTROL_ACCUM_DISABLE, PM_ACCUM_GLOBAL_CLEAR);
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, 334, 0x23, block, sizeof(block),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(ext_pm_field_get(tci++, 334, 0x23, PM_CONTROL_ACCUM_DISABLE),
		 0);

	mock.gem_counters[3] += 10;
	mock.gem_counters[4] += 20;
	two_counters_check(tci++, 0x23, 10, 20);
	ext_pm_set(tci++, 334, 0x23, block);
	CHECK_EQ(ext_pm_field_get(tci++, 334, 0x23, PM_CONTROL_ACCUM_DISABLE),
		 0);
	two_counters_check(tci++, 0x23, 0, 0);

	omci_set_u16(block + PM_CONTROL_ACCUM_DISABLE, PM_ACCUM_GLOBAL_DISABLE);
	ext_pm_set(tci++, 334, 0x23, block);
	mock.gem_counters[3] += 5;
	mock.gem_counters[4] += 5;
	two_counters_check(tci++, 0x23, 0, 0);

	omci_set_u16(block + PM_CONTROL_ACCUM_DISABLE, 0x0001);
	ext_pm_set(tci++, 334, 0x23, block);
	mock.gem_counters[3] += 5;
	mock.gem_counters[4] += 3;
	two_counters_check(tci++, 0x23, 0, 3);

	CHECK_EQ(request(tci++, OMCI_MT_DELETE, 334, 0x23, NULL, 0, true), 1);
	mock.gem_source = false;
}

/**
 * test_pm_port_change - a new Port-ID of the CTP starts from a baseline
 *
 * The mock source returns the totals of the new GEM port after the Set: the
 * difference to the totals of the old port counts no event (ITU-T G.988
 * clauses 9.2.3 and 9.2.13).
 */
static void test_pm_port_change(void)
{
	uint8_t pm_create[2] = { PM_NULL_POINTER >> 8, PM_NULL_POINTER & 0xff };
	uint8_t ctp[14] = { 0x01, 0x05, 0x80, 0x00, 0x03 };
	uint8_t set[4] = { 0x80, 0x00, 0x01, 0x06 };
	uint16_t tci = 0x0e80;

	memset(mock.gem_counters, 0, sizeof(mock.gem_counters));
	mock.gem_source = true;
	mock.gem_counters[3] = 1000;
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, ME_CLASS_GEM_CTP, 0x29, ctp,
			 sizeof(ctp), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, 341, 0x29, pm_create,
			 sizeof(pm_create), true), 1);
	omci.pm.interval_start = mock.now;
	mock.gem_counters[3] += 4;
	pm_sample_take();

	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_GEM_CTP, 0x29, set,
			 sizeof(set), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	mock.gem_counters[3] = 5000000;
	pm_sample_take();
	mock.gem_counters[3] += 2;
	CHECK_EQ(first_counter_get(tci++, OMCI_MT_GET_CURRENT_DATA, 341, 0x29),
		 6);

	CHECK_EQ(request(tci++, OMCI_MT_DELETE, 341, 0x29, NULL, 0, true), 1);
	CHECK_EQ(request(tci++, OMCI_MT_DELETE, ME_CLASS_GEM_CTP, 0x29, NULL,
			 0, true), 1);
	mock.gem_source = false;
}

/**
 * test_pm_source_change - a new parent or direction starts from a baseline
 *
 * The mock source returns the totals of the new source after the Set: the
 * difference to the totals of the old source counts no event.
 */
static void test_pm_source_change(void)
{
	uint8_t block[PM_CONTROL_BLOCK_LEN];
	uint16_t tci = 0x0d28;

	memset(mock.gem_counters, 0, sizeof(mock.gem_counters));
	mock.gem_source = true;
	mock.gem_counters[3] = 1000;
	mock.gem_counters[4] = 2000;
	ext_pm_block(block, PM_NULL_POINTER, 0);
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, 334, 0x25, block, sizeof(block),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	mock.gem_counters[3] += 4;
	two_counters_check(tci++, 0x25, 4, 0);

	ext_pm_block(block, PM_NULL_POINTER, PM_CONTROL_DOWNSTREAM);
	mock.gem_counters[3] = 5000000;
	mock.gem_counters[4] = 7;
	ext_pm_set(tci++, 334, 0x25, block);
	two_counters_check(tci++, 0x25, 4, 0);
	mock.gem_counters[3] += 2;
	two_counters_check(tci++, 0x25, 6, 0);

	ext_pm_block(block, PM_NULL_POINTER, PM_CONTROL_DOWNSTREAM);
	omci_set_u16(block + PM_CONTROL_PARENT_INST, PM_PARENT_INSTANCE + 1);
	mock.gem_counters[3] = 3;
	ext_pm_set(tci++, 334, 0x25, block);
	two_counters_check(tci++, 0x25, 6, 0);

	CHECK_EQ(request(tci++, OMCI_MT_DELETE, 334, 0x25, NULL, 0, true), 1);
	mock.gem_source = false;
}

/**
 * test_pm_tca_disable - a disabled threshold clears its TCA and raises none
 */
static void test_pm_tca_disable(void)
{
	uint8_t threshold[28] = { 0, 0, 0, 5 };
	uint8_t block[PM_CONTROL_BLOCK_LEN];
	uint16_t tci = 0x0d30;

	memset(mock.gem_counters, 0, sizeof(mock.gem_counters));
	mock.gem_source = true;
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, ME_CLASS_THRESHOLD_1, 5,
			 threshold, sizeof(threshold), true), 1);
	ext_pm_block(block, 5, 0);
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, 334, 0x24, block, sizeof(block),
			 true), 1);
	omci.pm.interval_start = mock.now;

	tx_clear();
	mock.gem_counters[3] += 6;
	pm_sample_take();
	tca_sent_check(334, 0x40);

	omci_set_u16(block + PM_CONTROL_TCA_DISABLE, 0x0001);
	ext_pm_set(tci++, 334, 0x24, block);
	tx_clear();
	pm_sample_take();
	tca_sent_check(334, 0);
	tx_clear();
	mock.gem_counters[3] += 6;
	pm_sample_take();
	CHECK_EQ(mock.tx_count, 0);

	CHECK_EQ(request(tci++, OMCI_MT_DELETE, 334, 0x24, NULL, 0, true), 1);
	CHECK_EQ(request(tci++, OMCI_MT_DELETE, ME_CLASS_THRESHOLD_1, 5, NULL,
			 0, true), 1);
	mock.gem_source = false;
}

/**
 * test_pm_threshold_class - ME 341 reads ME 273 and ME 425 reads ME 426
 * of the same id
 */
static void test_pm_threshold_class(void)
{
	uint8_t threshold[28] = { 0, 0, 0, 5 };
	uint8_t threshold_64[10] = { 0x80, 0x00, 0, 0, 0, 0, 0, 0, 0, 5 };
	uint8_t pm_create[2] = { 0, 6 };
	uint8_t block[PM_CONTROL_BLOCK_LEN];
	uint16_t tci = 0x0d40;

	memset(mock.gem_counters, 0, sizeof(mock.gem_counters));
	mock.gem_source = true;
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, ME_CLASS_THRESHOLD_1, 6,
			 threshold, sizeof(threshold), true), 1);
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, ME_CLASS_THRESHOLD_64, 6, NULL,
			 0, true), 1);
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, 341, 0x25, pm_create,
			 sizeof(pm_create), true), 1);
	ext_pm_block(block, 6, 0);
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, 425, 0x25, block, sizeof(block),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	omci.pm.interval_start = mock.now;

	tx_clear();
	mock.gem_counters[3] += 6;
	mock.gem_counters[7] += 6;
	pm_sample_take();
	tca_sent_check(341, 0x40);

	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_THRESHOLD_64, 6,
			 threshold_64, sizeof(threshold_64), true), 1);
	tx_clear();
	pm_sample_take();
	tca_sent_check(425, 0x40);

	CHECK_EQ(request(tci++, OMCI_MT_DELETE, 425, 0x25, NULL, 0, true), 1);
	CHECK_EQ(request(tci++, OMCI_MT_DELETE, 341, 0x25, NULL, 0, true), 1);
	CHECK_EQ(request(tci++, OMCI_MT_DELETE, ME_CLASS_THRESHOLD_64, 6, NULL,
			 0, true), 1);
	CHECK_EQ(request(tci++, OMCI_MT_DELETE, ME_CLASS_THRESHOLD_1, 6, NULL,
			 0, true), 1);
	mock.gem_source = false;
}

/**
 * test_pm_threshold_32_ones - a threshold of 0xFFFFFFFF raises its TCA
 */
static void test_pm_threshold_32_ones(void)
{
	uint8_t threshold[28] = { 0xff, 0xff, 0xff, 0xff };
	uint8_t threshold_64[10] = {
		0x80, 0x00, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff
	};
	uint8_t pm_create[2] = { 0, 7 };
	uint8_t block[PM_CONTROL_BLOCK_LEN];
	uint16_t tci = 0x0d50;

	memset(mock.gem_counters, 0, sizeof(mock.gem_counters));
	mock.gem_source = true;
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, ME_CLASS_THRESHOLD_1, 7,
			 threshold, sizeof(threshold), true), 1);
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, ME_CLASS_THRESHOLD_64, 7, NULL,
			 0, true), 1);
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_THRESHOLD_64, 7,
			 threshold_64, sizeof(threshold_64), true), 1);
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, 341, 0x26, pm_create,
			 sizeof(pm_create), true), 1);
	ext_pm_block(block, 7, 0);
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, 425, 0x26, block, sizeof(block),
			 true), 1);
	omci.pm.interval_start = mock.now;

	tx_clear();
	mock.gem_counters[7] += 0xffffffffull;
	pm_sample_take();
	tca_sent_check(341, 0x40);
	tx_clear();
	mock.gem_counters[3] += 0x100000000ull;
	pm_sample_take();
	tca_sent_check(425, 0x40);

	CHECK_EQ(request(tci++, OMCI_MT_DELETE, 425, 0x26, NULL, 0, true), 1);
	CHECK_EQ(request(tci++, OMCI_MT_DELETE, 341, 0x26, NULL, 0, true), 1);
	CHECK_EQ(request(tci++, OMCI_MT_DELETE, ME_CLASS_THRESHOLD_64, 7, NULL,
			 0, true), 1);
	CHECK_EQ(request(tci++, OMCI_MT_DELETE, ME_CLASS_THRESHOLD_1, 7, NULL,
			 0, true), 1);
	mock.gem_source = false;
}

/**
 * test_pm_tci_filter - a TCI filter is refused at create and at set
 */
static void test_pm_tci_filter(void)
{
	uint8_t block[PM_CONTROL_BLOCK_LEN];
	uint8_t set[2 + PM_CONTROL_BLOCK_LEN] = { 0x40, 0x00 };
	uint16_t tci = 0x0d60;
	const uint8_t *contents;

	ext_pm_block(block, PM_NULL_POINTER, PM_CONTROL_PBIT_FILTER);
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, 334, 0x27, block, sizeof(block),
			 true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_PARAMETER_ERROR);
	CHECK_EQ(omci_get_u16(contents + 1), ME_ATTR_MASK(2));
	CHECK(!mib_inst_find(&omci.mib, 334, 0x27));

	ext_pm_block(block, PM_NULL_POINTER, 0);
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, 425, 0x27, block, sizeof(block),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	ext_pm_block(set + 2, PM_NULL_POINTER, PM_CONTROL_VID_FILTER);
	CHECK_EQ(request(tci++, OMCI_MT_SET, 425, 0x27, set, sizeof(set), true),
		 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(omci_get_u16(contents + 1), 0);
	CHECK_EQ(omci_get_u16(contents + 3), ME_ATTR_MASK(2));
	CHECK_EQ(ext_pm_field_get(tci++, 425, 0x27, PM_CONTROL_FIELDS), 0);

	ext_pm_block(set + 2, PM_NULL_POINTER, 0);
	omci_set_u16(set + 2 + PM_CONTROL_PARENT_CLASS, 425);
	omci_set_u16(set + 2 + PM_CONTROL_PARENT_INST, 0x27);
	CHECK_EQ(request(tci++, OMCI_MT_SET, 425, 0x27, set, sizeof(set), true),
		 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(omci_get_u16(contents + 3), ME_ATTR_MASK(2));
	CHECK_EQ(ext_pm_field_get(tci++, 425, 0x27, PM_CONTROL_PARENT_CLASS),
		 ME_CLASS_PPTP_ETH_UNI);
	omci_set_u16(block + PM_CONTROL_PARENT_CLASS, 334);
	omci_set_u16(block + PM_CONTROL_PARENT_INST, 0x28);
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, 334, 0x28, block, sizeof(block),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);
	CHECK(!mib_inst_find(&omci.mib, 334, 0x28));

	CHECK_EQ(request(tci++, OMCI_MT_DELETE, 425, 0x27, NULL, 0, true), 1);
}

/**
 * test_pm_continuous - a continuous counter rolls over and keeps its value
 * across a synchronize time
 */
static void test_pm_continuous(void)
{
	uint8_t time[PM_SYNC_TIME_LEN] = { 0x07, 0xea, 9, 23, 14, 7, 30 };
	uint8_t block[PM_CONTROL_BLOCK_LEN];
	uint16_t tci = 0x0d10;

	memset(mock.gem_counters, 0, sizeof(mock.gem_counters));
	mock.gem_counters[3] = 100;
	mock.gem_source = true;
	ext_pm_block(block, PM_NULL_POINTER, PM_CONTROL_CONTINUOUS);
	CHECK_EQ(request(tci++, OMCI_MT_CREATE, 334, 0x21, block, sizeof(block),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	mock.now += PM_SAMPLE_MS + 1;
	omci_poll(&omci);
	mock.gem_counters[3] += 0x100000005ull;
	mock.now += PM_SAMPLE_MS + 1;
	omci_poll(&omci);
	CHECK_EQ(first_counter_get(tci++, OMCI_MT_GET, 334, 0x21), 5);

	mock.gem_counters[3] += 45;
	CHECK_EQ(request(tci++, OMCI_MT_SYNC_TIME, ME_CLASS_ONU_G, 0, time,
			 sizeof(time), true), 1);
	CHECK_EQ(first_counter_get(tci++, OMCI_MT_GET, 334, 0x21), 50);

	CHECK_EQ(request(tci++, OMCI_MT_DELETE, 334, 0x21, NULL, 0, true), 1);
	mock.gem_source = false;
}

/**
 * test_swdl - a software download of 100 bytes in four sections
 *
 * The CRC of "123456789" is the check value 0xfc891918. Start software
 * download on the active image 0 is refused. A section out of order and an
 * image with a wrong CRC are refused. End software download answers device
 * busy while the image is checked (also for a repeated TCI) and OK once the
 * check succeeded. Activate and commit answer processing error, since the
 * core stops at a verified image.
 */
static void test_swdl(void)
{
	static const uint8_t check[] = "123456789";
	uint8_t image[100];
	uint8_t start[6] = { 3, 0, 0, 0, 100, 1 };
	uint8_t section[32];
	uint8_t end[9];
	uint32_t crc;
	unsigned int i, n, pos = 0;
	const uint8_t *contents;
	struct mib_inst *img;
	uint8_t mds = mib_mds_get(&omci.mib);
	uint64_t dups = omci.stats.duplicates;

	CHECK_EQ(omci_crc32(SWDL_CRC_INIT, check, 9) ^ 0xffffffffu,
		 0xfc891918u);

	for (i = 0; i < sizeof(image); i++)
		image[i] = i * 7 + 3;
	crc = omci_crc32(SWDL_CRC_INIT, image, sizeof(image)) ^ 0xffffffffu;

	CHECK_EQ(request(0x90, OMCI_MT_START_SW_DOWNLOAD, 7, 0, start,
			 sizeof(start), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PROCESSING_ERROR);
	CHECK_EQ(request(0x91, OMCI_MT_START_SW_DOWNLOAD, 7, 1, start,
			 sizeof(start), true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	CHECK_EQ(contents[1], 3);
	CHECK_EQ(contents[2], 1);
	CHECK_EQ(omci_get_u16(contents + 3), 1);
	CHECK_EQ(contents[5], OMCI_RESULT_OK);
	CHECK_EQ(mock.image_begins, 1);
	CHECK_EQ(mib_mds_get(&omci.mib), mds + 1);
	img = mib_inst_find(&omci.mib, 7, 1);
	CHECK_EQ(mib_attr_uint(img, 4), 0);

	for (n = 0; n < 4; n++) {
		memset(section, 0, sizeof(section));
		section[0] = n;
		memcpy(section + 1, image + pos, n == 3 ? 7 : 31);
		pos += 31;
		CHECK_EQ(request(0x92, OMCI_MT_DOWNLOAD_SECTION, 7, 1, section,
				 sizeof(section), n == 3), n == 3 ? 1 : 0);
	}
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	CHECK_EQ(contents[1], 3);
	CHECK_EQ(mib_mds_get(&omci.mib), mds + 1);
	CHECK_EQ(mock.image_written, 100);
	CHECK_MEM(mock.image, image, 100);

	memset(section, 0, sizeof(section));
	section[0] = 1;
	CHECK_EQ(request(0x93, OMCI_MT_DOWNLOAD_SECTION, 7, 1, section,
			 sizeof(section), true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_PROCESSING_ERROR);
	CHECK_EQ(contents[1], 1);

	memset(end, 0, sizeof(end));
	omci_set_u32(end, crc ^ 1);
	omci_set_u32(end + 4, 100);
	CHECK_EQ(request(0x94, OMCI_MT_END_SW_DOWNLOAD, 7, 1, end, sizeof(end),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PROCESSING_ERROR);
	CHECK_EQ(mock.image_discards, 1);
	CHECK_EQ(omci.swdl.state, SWDL_IDLE);
	CHECK_EQ(mib_mds_get(&omci.mib), mds + 1);

	pos = 0;
	CHECK_EQ(request(0x95, OMCI_MT_START_SW_DOWNLOAD, 7, 1, start,
			 sizeof(start), true), 1);
	CHECK_EQ(mib_mds_get(&omci.mib), mds + 2);
	for (n = 0; n < 4; n++) {
		memset(section, 0, sizeof(section));
		section[0] = n;
		memcpy(section + 1, image + pos, n == 3 ? 7 : 31);
		pos += 31;
		request(0x96, OMCI_MT_DOWNLOAD_SECTION, 7, 1, section,
			sizeof(section), n == 3);
	}
	omci_set_u32(end, crc);
	CHECK_EQ(request(0x97, OMCI_MT_END_SW_DOWNLOAD, 7, 1, end, sizeof(end),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_DEVICE_BUSY);
	CHECK_EQ(mock.image_verifies, 1);
	CHECK_EQ(request(0x97, OMCI_MT_END_SW_DOWNLOAD, 7, 1, end, sizeof(end),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_DEVICE_BUSY);
	CHECK_EQ(omci.stats.duplicates, dups);
	CHECK_EQ(mib_mds_get(&omci.mib), mds + 2);

	omci_swdl_verified(&omci, 1, true, T_IMAGE_VERSION);
	CHECK_EQ(request(0x98, OMCI_MT_END_SW_DOWNLOAD, 7, 1, end, sizeof(end),
			 true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	CHECK_EQ(contents[1], 1);
	CHECK_EQ(omci_get_u16(contents + 2), 1);
	CHECK_EQ(contents[4], OMCI_RESULT_OK);
	CHECK_EQ(mib_attr_uint(img, 4), 1);
	CHECK_MEM(mib_attr_ptr(img, SW_IMAGE_VERSION), T_IMAGE_VERSION,
		  SW_IMAGE_VERSION_LEN);
	CHECK_MEM(mib_attr_ptr(img, 6), T_ZEROS, 16);
	CHECK_EQ(omci.swdl.state, SWDL_IDLE);
	CHECK_EQ(mib_mds_get(&omci.mib), mds + 3);
	CHECK_EQ(request(0x98, OMCI_MT_END_SW_DOWNLOAD, 7, 1, end, sizeof(end),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(omci.stats.duplicates, dups + 1);

	CHECK_EQ(request(0x99, OMCI_MT_ACTIVATE_IMAGE, 7, 1, NULL, 0, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PROCESSING_ERROR);
	CHECK_EQ(request(0x9a, OMCI_MT_COMMIT_IMAGE, 7, 1, NULL, 0, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PROCESSING_ERROR);
	CHECK_EQ(mib_mds_get(&omci.mib), mds + 3);

	CHECK_EQ(request(0x9b, OMCI_MT_START_SW_DOWNLOAD, 7, 0xffff, start,
			 sizeof(start), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_UNKNOWN_INSTANCE);
	CHECK_EQ(request(0x9c, OMCI_MT_END_SW_DOWNLOAD, 7, 1, end, sizeof(end),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PROCESSING_ERROR);
}

/**
 * test_swdl_mixed_sets - extended sections after a baseline start
 *
 * A baseline start sizes the window for 31-byte sections; an extended
 * section of 1000 bytes in the same window must still be taken.
 */
static void test_swdl_mixed_sets(void)
{
	uint8_t start[5] = { 1, 0, 0, 0x04, 0x07 };
	uint8_t baseline[1 + SWDL_SECTION_BASELINE];
	uint8_t extended[1 + 1000];
	uint16_t tci = 0x0e00;
	const uint8_t *contents;

	CHECK_EQ(request(tci++, OMCI_MT_START_SW_DOWNLOAD, 7, 1, start,
			 sizeof(start), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(reply_contents()[1], 1);

	memset(baseline, 0x5a, sizeof(baseline));
	baseline[0] = 0;
	request(tci++, OMCI_MT_DOWNLOAD_SECTION, 7, 1, baseline,
		sizeof(baseline), false);
	memset(extended, 0xa5, sizeof(extended));
	extended[0] = 1;
	CHECK_EQ(request_ext(tci++, OMCI_MT_DOWNLOAD_SECTION, 7, 1, extended,
			     sizeof(extended)), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	CHECK_EQ(contents[1], 1);
	CHECK_EQ(omci.swdl.received, SWDL_SECTION_BASELINE + 1000);
	CHECK_MEM(mock.image, baseline + 1, SWDL_SECTION_BASELINE);
	CHECK_MEM(mock.image + SWDL_SECTION_BASELINE, extended + 1, 1000);

	swdl_free(&omci);
}

/**
 * swdl_one_section - download an image of one section up to its check
 * @tci: the next transaction id, advanced
 * @end: filled with the contents of the end software download
 */
static void swdl_one_section(uint16_t *tci, uint8_t *end)
{
	uint8_t start[5] = { 0, 0, 0, 0, SWDL_SECTION_BASELINE };
	uint8_t section[1 + SWDL_SECTION_BASELINE];

	CHECK_EQ(request((*tci)++, OMCI_MT_START_SW_DOWNLOAD, 7, 1, start,
			 sizeof(start), true), 1);
	memset(section, 0x3c, sizeof(section));
	section[0] = 0;
	CHECK_EQ(request((*tci)++, OMCI_MT_DOWNLOAD_SECTION, 7, 1, section,
			 sizeof(section), true), 1);
	omci_set_u32(end, omci_crc32(SWDL_CRC_INIT, section + 1,
				     SWDL_SECTION_BASELINE) ^ 0xffffffffu);
	omci_set_u32(end + 4, SWDL_SECTION_BASELINE);
	CHECK_EQ(request((*tci)++, OMCI_MT_END_SW_DOWNLOAD, 7, 1, end, 8, true),
		 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_DEVICE_BUSY);
}

/**
 * test_swdl_verify_timeout - a check of the image that never ends
 *
 * The OLT asks for the end of the download while the check runs; the
 * download is abandoned after SWDL_VERIFY_TIMEOUT_MS all the same.
 */
static void test_swdl_verify_timeout(void)
{
	unsigned int discards = mock.image_discards;
	uint16_t tci = 0x0e10;
	uint8_t end[8];
	uint64_t begun;

	swdl_one_section(&tci, end);
	begun = mock.now;

	while (mock.now - begun < SWDL_VERIFY_TIMEOUT_MS - SWDL_TIMEOUT_MS) {
		mock.now += SWDL_TIMEOUT_MS - 1;
		omci_poll(&omci);
		CHECK_EQ(request(tci++, OMCI_MT_END_SW_DOWNLOAD, 7, 1, end,
				 sizeof(end), true), 1);
		CHECK_EQ(reply_contents()[0], OMCI_RESULT_DEVICE_BUSY);
	}
	CHECK_EQ(omci.swdl.state, SWDL_VERIFYING);
	mock.now = begun + SWDL_VERIFY_TIMEOUT_MS;
	omci_poll(&omci);
	CHECK_EQ(omci.swdl.state, SWDL_IDLE);
	CHECK_EQ(mock.image_discards, discards + 1);
}

/**
 * test_swdl_abort_verifying - an abort end during and after the image check
 *
 * An end software download with a zero CRC and size aborts the download
 * while the check runs. It also aborts it after the check passed: the
 * image stays not valid (ITU-T G.988 clause I.3.2.1).
 */
static void test_swdl_abort_verifying(void)
{
	uint8_t abort_end[8] = { 0 };
	struct mib_inst *image;
	unsigned int discards;
	uint16_t tci = 0x0e80;
	uint8_t end[8];

	image = mib_inst_find(&omci.mib, ME_CLASS_SOFTWARE_IMAGE, 1);
	CHECK(image != NULL);
	if (!image)
		return;

	discards = mock.image_discards;
	swdl_one_section(&tci, end);
	CHECK_EQ(request(tci++, OMCI_MT_END_SW_DOWNLOAD, 7, 1, abort_end,
			 sizeof(abort_end), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PROCESSING_ERROR);
	CHECK_EQ(omci.swdl.state, SWDL_IDLE);
	CHECK_EQ(mock.image_discards, discards + 1);

	swdl_one_section(&tci, end);
	omci_swdl_verified(&omci, 1, true, NULL);
	CHECK_EQ(request(tci++, OMCI_MT_END_SW_DOWNLOAD, 7, 1, abort_end,
			 sizeof(abort_end), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PROCESSING_ERROR);
	CHECK_EQ(omci.swdl.state, SWDL_IDLE);
	CHECK_EQ(mock.image_discards, discards + 2);
	CHECK_EQ(mib_attr_uint(image, SW_IMAGE_VALID), 0);
	CHECK_EQ(omci.swdl.verified & 0x02, 0);
}

/**
 * test_result_written - three early failures write their result byte
 *
 * Start software download on software image 2 answers unknown instance.
 * An extended download section without contents answers parameter error.
 * A PM create whose entry cannot be allocated answers processing error
 * and leaves no instance, so get current data answers unknown instance.
 */
static void test_result_written(void)
{
	uint8_t start[6] = { 3, 0, 0, 0, 100, 1 };
	uint8_t threshold[28] = { 0, 0, 0, 5 };
	uint8_t pm_create[2] = { 0, 1 };
	uint8_t current[2] = { 0x3c, 0x00 };
	struct mib_inst *image;

	seed_inst(&omci, ME_CLASS_SOFTWARE_IMAGE, 2);
	image = mib_inst_find(&omci.mib, ME_CLASS_SOFTWARE_IMAGE, 2);
	CHECK_EQ(request(0x0f20, OMCI_MT_START_SW_DOWNLOAD,
			 ME_CLASS_SOFTWARE_IMAGE, 2, start, sizeof(start),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_UNKNOWN_INSTANCE);
	CHECK_EQ(request_ext(0x0f21, OMCI_MT_START_SW_DOWNLOAD,
			     ME_CLASS_SOFTWARE_IMAGE, 2, start, sizeof(start)),
		 1);
	CHECK_EQ(omci_get_u16(last_tx() + 8), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_UNKNOWN_INSTANCE);
	if (image)
		mib_inst_delete(&omci.mib, image);
	CHECK_EQ(request_ext(0x0f27, OMCI_MT_DOWNLOAD_SECTION,
			     ME_CLASS_SOFTWARE_IMAGE, 1, NULL, 0), 1);
	CHECK_EQ(omci_get_u16(last_tx() + 8), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);
	omci_omcc_set(&omci, false);
	omci_omcc_set(&omci, true);

	CHECK_EQ(request(0x0f22, OMCI_MT_CREATE, 273, 1, threshold,
			 sizeof(threshold), true), 1);
	calloc_fail = true;
	CHECK_EQ(request(0x0f23, OMCI_MT_CREATE, 341, 5, pm_create,
			 sizeof(pm_create), true), 1);
	calloc_fail = false;
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PROCESSING_ERROR);
	CHECK_EQ(request(0x0f24, OMCI_MT_GET_CURRENT_DATA, 341, 5, current,
			 sizeof(current), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_UNKNOWN_INSTANCE);
	CHECK_EQ(request(0x0f26, OMCI_MT_DELETE, 273, 1, NULL, 0, true), 1);
}

/**
 * test_upload_pm - a MIB upload reads no PM counter
 *
 * No PM class uploads an attribute other than the threshold data pointer
 * (ITU-T G.988 clause I.1.3.2), so the upload calls no pm_read.
 */
static void test_upload_pm(void)
{
	uint8_t threshold[28] = { 0, 0, 0, 5 };
	uint8_t pm_create[2] = { 0, 1 };
	unsigned int i, n, reads;

	for (i = 0; i < me_class_count; i++) {
		const struct me_class *cls = &me_classes[i];

		if (cls->pm == ME_PM_NONE)
			continue;
		for (n = 1; n <= cls->n_attrs; n++) {
			if (n != 2)
				CHECK(!(me_class_attr(cls, n)->flags &
					ME_ATTR_UPLOAD));
		}
	}

	mock.gem_source = true;
	CHECK_EQ(request(0x0f30, OMCI_MT_CREATE, 273, 1, threshold,
			 sizeof(threshold), true), 1);
	CHECK_EQ(request(0x0f31, OMCI_MT_CREATE, 341, 6, pm_create,
			 sizeof(pm_create), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	reads = mock.pm_reads;
	CHECK_EQ(request(0x0f32, OMCI_MT_MIB_UPLOAD, ME_CLASS_ONU_DATA, 0, NULL,
			 0, true), 1);
	CHECK_EQ(mock.pm_reads, reads);
	CHECK_EQ(request(0x0f33, OMCI_MT_DELETE, 341, 6, NULL, 0, true), 1);
	CHECK_EQ(request(0x0f34, OMCI_MT_DELETE, 273, 1, NULL, 0, true), 1);
	mock.gem_source = false;
}

/**
 * row_first - the first row of a table attribute
 * @inst: the instance
 * @attr_no: the table attribute
 *
 * Return: the row, or NULL for an empty table.
 */
static struct mib_row *row_first(struct mib_inst *inst, unsigned int attr_no)
{
	if (list_empty(&inst->rows[attr_no - 1]))
		return NULL;
	return list_first_entry(&inst->rows[attr_no - 1], struct mib_row, list);
}

/**
 * test_tables - add, replace and remove table rows by key
 *
 * The received frame VLAN tagging operation table of ME 171 starts with
 * its three default rows; attribute 2 reports its capacity. A new row
 * beyond it is refused with result 9 and the attribute in the execution
 * mask (ITU-T G.988 clause A.1.1); a row that replaces or deletes one is
 * not. The tables of ME 171, ME 281 and ME 309 add, rewrite, remove and
 * clear rows.
 */
static void test_tables(void)
{
	const uint8_t *contents;
	unsigned int i;
	uint8_t evtocd_create[3] = { 2, 0x01, 0x01 };
	uint8_t evtocd_set[18] = {
		0x04, 0x00,
		0xf8, 0x00, 0x00, 0x00, 0x80, 0x0a, 0x00, 0x00,
		0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	};
	uint8_t mcast_create[10] = { 0x00, 0x05, 1, 0, 0, 0, 0, 0, 0, 0 };
	uint8_t mcast_set[14] = {
		0x00, 0x80,
		0x0f, 0xff, 0x00, 0x00, 0xe0, 0x01, 0x01, 0x01,
		0xe0, 0x01, 0x01, 0x0a,
	};
	uint8_t ops_create[26] = { 3 };
	uint8_t acl_set[26] = { 0x02, 0x00, 0x40, 0x05, 0x0f, 0xff };
	struct mib_inst *inst;
	struct mib_row *row;
	uint16_t tci = 0x0400;

	CHECK_EQ(request(tci++, OMCI_MT_CREATE, ME_CLASS_EVTOCD, 0x0101,
			 evtocd_create, sizeof(evtocd_create), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	inst = mib_inst_find(&omci.mib, ME_CLASS_EVTOCD, 0x0101);
	CHECK(inst);
	CHECK_EQ(mib_attr_uint(inst, EVTOCD_ATTR_MAX_SIZE), EVTOCD_ROWS_MAX);
	CHECK_EQ(mib_rows_size(inst, EVTOCD_ATTR_ROWS), 3 * EVTOCD_ROW_SIZE);
	list_for_each_entry(row, &inst->rows[EVTOCD_ATTR_ROWS - 1], list)
		CHECK_EQ(omci_evtocd_row_default(row->data),
			 EVTOCD_ROW_DEFAULT_PASS);

	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_EVTOCD, 0x0101,
			 evtocd_set, sizeof(evtocd_set), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(inst, EVTOCD_ATTR_ROWS), 4 * EVTOCD_ROW_SIZE);
	evtocd_set[11] = 0x0e;
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_EVTOCD, 0x0101,
			 evtocd_set, sizeof(evtocd_set), true), 1);
	CHECK_EQ(mib_rows_size(inst, EVTOCD_ATTR_ROWS), 4 * EVTOCD_ROW_SIZE);
	row = mib_row_find(inst, EVTOCD_ATTR_ROWS, evtocd_set + 2,
			   EVTOCD_ROW_KEY);
	CHECK(row);
	CHECK_EQ(row->data[9], 0x0e);
	memset(evtocd_set + 10, 0xff, 8);
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_EVTOCD, 0x0101,
			 evtocd_set, sizeof(evtocd_set), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(inst, EVTOCD_ATTR_ROWS), 3 * EVTOCD_ROW_SIZE);
	CHECK(!mib_row_find(inst, EVTOCD_ATTR_ROWS, evtocd_set + 2,
			    EVTOCD_ROW_KEY));

	CHECK_EQ(request(tci++, OMCI_MT_CREATE, ME_CLASS_EVTOCD, 0x0102,
			 evtocd_create, sizeof(evtocd_create), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	inst = mib_inst_find(&omci.mib, ME_CLASS_EVTOCD, 0x0102);
	CHECK(inst);
	memset(evtocd_set + 10, 0, 8);
	evtocd_set[11] = 0x0f;
	for (i = 3; i <= EVTOCD_ROWS_MAX; i++) {
		evtocd_set[7] = i;
		CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_EVTOCD, 0x0102,
				 evtocd_set, sizeof(evtocd_set), true), 1);
		contents = reply_contents();
		if (i < EVTOCD_ROWS_MAX) {
			CHECK_EQ(contents[0], OMCI_RESULT_OK);
			continue;
		}
		CHECK_EQ(contents[0], OMCI_RESULT_ATTRIBUTES_FAILED);
		CHECK_EQ(omci_get_u16(contents + 3), 0x0400);
	}
	CHECK_EQ(mib_rows_size(inst, EVTOCD_ATTR_ROWS),
		 EVTOCD_ROWS_MAX * EVTOCD_ROW_SIZE);
	evtocd_set[7] = 3;
	evtocd_set[11] = 0x0e;
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_EVTOCD, 0x0102,
			 evtocd_set, sizeof(evtocd_set), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	memset(evtocd_set + 10, 0xff, 8);
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_EVTOCD, 0x0102,
			 evtocd_set, sizeof(evtocd_set), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(inst, EVTOCD_ATTR_ROWS),
		 (EVTOCD_ROWS_MAX - 1) * EVTOCD_ROW_SIZE);
	CHECK_EQ(request(tci++, OMCI_MT_DELETE, ME_CLASS_EVTOCD, 0x0102, NULL,
			 0, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);

	CHECK_EQ(request(tci++, OMCI_MT_CREATE, ME_CLASS_MCAST_GEM_IWTP, 5,
			 mcast_create, sizeof(mcast_create), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	inst = mib_inst_find(&omci.mib, ME_CLASS_MCAST_GEM_IWTP, 5);
	CHECK(inst);
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_MCAST_GEM_IWTP, 5,
			 mcast_set, sizeof(mcast_set), true), 1);
	CHECK_EQ(mib_rows_size(inst, 9), 12);
	mcast_set[13] = 0x0b;
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_MCAST_GEM_IWTP, 5,
			 mcast_set, sizeof(mcast_set), true), 1);
	CHECK_EQ(mib_rows_size(inst, 9), 12);
	memset(mcast_set + 6, 0, 8);
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_MCAST_GEM_IWTP, 5,
			 mcast_set, sizeof(mcast_set), true), 1);
	CHECK_EQ(mib_rows_size(inst, 9), 0);

	CHECK_EQ(request(tci++, OMCI_MT_CREATE, ME_CLASS_MCAST_OPS, 1,
			 ops_create, sizeof(ops_create), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	inst = mib_inst_find(&omci.mib, ME_CLASS_MCAST_OPS, 1);
	CHECK(inst);
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_MCAST_OPS, 1, acl_set,
			 sizeof(acl_set), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	row = row_first(inst, 7);
	CHECK(row);
	CHECK_EQ(omci_get_u16(row->data), 0x0005);
	acl_set[2] = 0x48;
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_MCAST_OPS, 1, acl_set,
			 sizeof(acl_set), true), 1);
	CHECK_EQ(mib_rows_size(inst, 7), 48);
	acl_set[2] = 0x40;
	acl_set[4] = 0x01;
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_MCAST_OPS, 1, acl_set,
			 sizeof(acl_set), true), 1);
	CHECK_EQ(mib_rows_size(inst, 7), 48);
	CHECK_EQ(row_first(inst, 7)->data[2], 0x01);
	acl_set[2] = 0x80;
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_MCAST_OPS, 1, acl_set,
			 sizeof(acl_set), true), 1);
	CHECK_EQ(mib_rows_size(inst, 7), 0);
	acl_set[2] = 0x40;
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_MCAST_OPS, 1, acl_set,
			 sizeof(acl_set), true), 1);
	acl_set[3] = 0x06;
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_MCAST_OPS, 1, acl_set,
			 sizeof(acl_set), true), 1);
	CHECK_EQ(mib_rows_size(inst, 7), 48);
	acl_set[2] = 0xc0;
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_MCAST_OPS, 1, acl_set,
			 sizeof(acl_set), true), 1);
	CHECK_EQ(mib_rows_size(inst, 7), 0);
	acl_set[2] = 0x00;
	CHECK_EQ(request(tci++, OMCI_MT_SET, ME_CLASS_MCAST_OPS, 1, acl_set,
			 sizeof(acl_set), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(mib_rows_size(inst, 7), 0);
}

/**
 * test_set_table - the set table command on ME 171
 *
 * Two rows go into the received frame VLAN tagging operation table in one
 * extended command and move the MIB data sync once. A baseline command
 * answers not supported. A mask of two bits and rows that do not divide
 * the contents answer parameter error. The unsupported enhanced table
 * (attribute 10) answers result 9 without a row (ITU-T G.988 clauses
 * A.2.42, A.2.43).
 */
static void test_set_table(void)
{
	uint8_t create[3] = { 2, 0x01, 0x02 };
	uint8_t rows[2 + 2 * EVTOCD_ROW_SIZE] = {
		0x04, 0x00,
		0xf8, 0x00, 0x00, 0x00, 0x80, 0x0a, 0x00, 0x00,
		0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xf8, 0x00, 0x00, 0x00, 0x80, 0x0b, 0x00, 0x00,
		0x00, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	};
	uint8_t enhanced[2 + 28] = { 0x00, 0x40 };
	struct mib_inst *inst;
	uint16_t tci = 0x0480;
	uint8_t mds;

	CHECK_EQ(request(tci++, OMCI_MT_CREATE, ME_CLASS_EVTOCD, 0x0102, create,
			 sizeof(create), true), 1);
	inst = mib_inst_find(&omci.mib, ME_CLASS_EVTOCD, 0x0102);
	CHECK(inst);
	if (!inst)
		return;

	mds = mib_mds_get(&omci.mib);
	CHECK_EQ(request_ext(tci++, OMCI_MT_SET_TABLE, ME_CLASS_EVTOCD, 0x0102,
			     rows, sizeof(rows)), 1);
	CHECK_EQ(omci_get_u16(last_tx() + 8), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(inst, EVTOCD_ATTR_ROWS), 5 * EVTOCD_ROW_SIZE);
	CHECK(mib_row_find(inst, EVTOCD_ATTR_ROWS, rows + 2, EVTOCD_ROW_KEY));
	CHECK(mib_row_find(inst, EVTOCD_ATTR_ROWS, rows + 2 + EVTOCD_ROW_SIZE,
			   EVTOCD_ROW_KEY));
	CHECK_EQ(mib_mds_get(&omci.mib), mds + 1);

	CHECK_EQ(request(tci++, OMCI_MT_SET_TABLE, ME_CLASS_EVTOCD, 0x0102,
			 rows, OMCI_BASELINE_CONTENTS, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_NOT_SUPPORTED);
	rows[1] = 0x01;
	CHECK_EQ(request_ext(tci++, OMCI_MT_SET_TABLE, ME_CLASS_EVTOCD, 0x0102,
			     rows, sizeof(rows)), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);
	rows[1] = 0x00;
	CHECK_EQ(request_ext(tci++, OMCI_MT_SET_TABLE, ME_CLASS_EVTOCD, 0x0102,
			     rows, sizeof(rows) - 1), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);

	mds = mib_mds_get(&omci.mib);
	CHECK_EQ(request_ext(tci++, OMCI_MT_SET_TABLE, ME_CLASS_EVTOCD, 0x0102,
			     enhanced, sizeof(enhanced)), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(mib_rows_size(inst, 10), 0);
	CHECK_EQ(mib_mds_get(&omci.mib), mds);

	CHECK_EQ(request(tci++, OMCI_MT_DELETE, ME_CLASS_EVTOCD, 0x0102, NULL,
			 0, true), 1);
}

static void acl_row_put(uint8_t *row, uint16_t ctrl, uint32_t first,
			uint32_t last)
{
	memset(row, 0, 24);
	omci_set_u16(row, ctrl);
	omci_set_u16(row + 2, 0x0fff);
	omci_set_u32(row + 10, first);
	omci_set_u32(row + 14, last);
}

static void test_set_table_ranges(void)
{
	uint8_t create[26] = { MCAST_IGMP_V3 };
	uint8_t rows[2 + 2 * 24] = { 0x02, 0x00 };
	struct mib_inst *inst;
	uint16_t tci = 0x04c0;

	CHECK_EQ(request(tci++, OMCI_MT_CREATE, ME_CLASS_MCAST_OPS, 9, create,
			 sizeof(create), true), 1);
	inst = mib_inst_find(&omci.mib, ME_CLASS_MCAST_OPS, 9);
	CHECK(inst);
	if (!inst)
		return;
	acl_row_put(rows + 2, 0x4001, 0xe0010100, 0xe00101ff);
	acl_row_put(rows + 26, 0x4002, 0xe0010200, 0xe00102ff);
	CHECK_EQ(request_ext(tci++, OMCI_MT_SET_TABLE, ME_CLASS_MCAST_OPS, 9,
			     rows, sizeof(rows)), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);

	acl_row_put(rows + 2, 0x4001, 0xe0010200, 0xe00102ff);
	acl_row_put(rows + 26, 0x4002, 0xe0010100, 0xe00101ff);
	CHECK_EQ(request_ext(tci++, OMCI_MT_SET_TABLE, ME_CLASS_MCAST_OPS, 9,
			     rows, sizeof(rows)), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);

	acl_row_put(rows + 2, 0x4003, 0xe0010100, 0xe00101ff);
	acl_row_put(rows + 26, 0x8002, 0, 0);
	CHECK_EQ(request_ext(tci++, OMCI_MT_SET_TABLE, ME_CLASS_MCAST_OPS, 9,
			     rows, sizeof(rows)), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(inst, MCAST_OPS_DYNAMIC_ACL), 2 * 24);

	acl_row_put(rows + 2, 0x4004, 0xe0010100, 0xe00101ff);
	acl_row_put(rows + 26, 0x4005, 0xe0010300, 0xe00103ff);
	CHECK_EQ(request_ext(tci++, OMCI_MT_SET_TABLE, ME_CLASS_MCAST_OPS, 9,
			     rows, sizeof(rows)), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(mib_rows_size(inst, MCAST_OPS_DYNAMIC_ACL), 3 * 24);
	CHECK_EQ(request(tci++, OMCI_MT_DELETE, ME_CLASS_MCAST_OPS, 9, NULL, 0,
			 true), 1);
}

/**
 * filter_row_set - write one row of the MAC bridge port filter table
 * @tci: the transaction id
 * @entry: the entry number
 * @filter: the filter byte, with the add or remove bits
 * @mac_last: the last byte of the MAC address
 *
 * Return: the result code of the response.
 */
static uint8_t filter_row_set(uint16_t tci, uint8_t entry, uint8_t filter,
			      uint8_t mac_last)
{
	uint8_t set[10] = { 0x80, 0x00, entry, filter, 0x00, 0x11, 0x22, 0x33,
			    0x44, mac_last };

	CHECK_EQ(request(tci, OMCI_MT_SET, ME_CLASS_PORT_FILTER_TABLE, 0x0201,
			 set, sizeof(set), true), 1);
	return reply_contents()[0];
}

/**
 * test_tables_filter - add, rewrite, remove and clear MAC filter rows
 */
static void test_tables_filter(void)
{
	struct mib_inst *inst;
	struct mib_row *row;
	uint16_t tci = 0x0f00;

	seed_inst(&omci, ME_CLASS_PORT_FILTER_TABLE, 0x0201);
	inst = mib_inst_find(&omci.mib, ME_CLASS_PORT_FILTER_TABLE, 0x0201);
	CHECK(inst);
	if (!inst)
		return;

	CHECK_EQ(filter_row_set(tci++, 1, 0x40, 0x55), OMCI_RESULT_OK);
	CHECK_EQ(filter_row_set(tci++, 2, 0x41, 0x66), OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(inst, 1), 16);
	CHECK_EQ(filter_row_set(tci++, 1, 0x43, 0x77), OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(inst, 1), 16);
	row = row_first(inst, 1);
	CHECK(row);
	if (row) {
		CHECK_EQ(row->data[0], 1);
		CHECK_EQ(row->data[1], 0x03);
		CHECK_EQ(row->data[7], 0x77);
	}
	CHECK_EQ(filter_row_set(tci++, 2, 0x00, 0), OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(inst, 1), 8);
	CHECK_EQ(filter_row_set(tci++, 0, 0x80, 0), OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(inst, 1), 0);
	CHECK_EQ(filter_row_set(tci++, 3, 0xc0, 0x55),
		 OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(mib_rows_size(inst, 1), 0);

	mib_inst_delete(&omci.mib, inst);
}

/**
 * security_row_set - write one row of a table of ME 332
 * @tci: the transaction id
 * @attr_no: the table attribute
 * @first: the first byte of the row
 * @second: the second byte of the row
 *
 * Return: the result code of the response.
 */
static uint8_t security_row_set(uint16_t tci, unsigned int attr_no,
				uint8_t first, uint8_t second)
{
	const struct me_attr *attr;
	uint8_t set[2 + 18];

	attr = me_class_attr(me_class_find(ME_CLASS_ENHANCED_SECURITY),
			     attr_no);
	memset(set, 0x6b, sizeof(set));
	omci_set_u16(set, ME_ATTR_MASK(attr_no));
	set[2] = first;
	set[3] = second;
	CHECK_EQ(request(tci, OMCI_MT_SET, ME_CLASS_ENHANCED_SECURITY, 0, set,
			 2 + attr->size, true), 1);
	return reply_contents()[0];
}

/**
 * test_tables_security - the row conventions of the ME 332 tables
 *
 * Row 0 clears the OLT random challenge table; the broadcast key table
 * carries its operation in the row control byte and reads it back as 0.
 */
static void test_tables_security(void)
{
	struct mib_inst *inst;
	uint16_t tci = 0x0f10;

	seed_inst(&omci, ME_CLASS_ENHANCED_SECURITY, 0);
	inst = mib_inst_find(&omci.mib, ME_CLASS_ENHANCED_SECURITY, 0);
	CHECK(inst);
	if (!inst)
		return;

	CHECK_EQ(security_row_set(tci++, 2, 1, 0x10), OMCI_RESULT_OK);
	CHECK_EQ(security_row_set(tci++, 2, 2, 0x20), OMCI_RESULT_OK);
	CHECK_EQ(security_row_set(tci++, 2, 1, 0x30), OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(inst, 2), 2 * 17);
	CHECK_EQ(row_first(inst, 2)->data[1], 0x30);
	CHECK_EQ(security_row_set(tci++, 2, 0, 0), OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(inst, 2), 0);

	CHECK_EQ(security_row_set(tci++, 11, 0x00, 0x41), OMCI_RESULT_OK);
	CHECK_EQ(security_row_set(tci++, 11, 0x00, 0x42), OMCI_RESULT_OK);
	CHECK_EQ(security_row_set(tci++, 11, 0x10, 0x41), OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(inst, 11), 2 * 18);
	CHECK_EQ(row_first(inst, 11)->data[0], 0x10);
	CHECK_EQ(security_row_set(tci++, 11, 0x01, 0x42), OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(inst, 11), 18);
	CHECK_EQ(security_row_set(tci++, 11, 0x02, 0), OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(inst, 11), 0);
	CHECK_EQ(security_row_set(tci++, 11, 0x03, 0x41),
		 OMCI_RESULT_ATTRIBUTES_FAILED);

	mib_inst_delete(&omci.mib, inst);
}

/**
 * test_get_next - get next on table attributes
 *
 * An empty table answers size 0 and one get next. A sequence number past
 * the table answers parameter error in both formats. The table of ME 171
 * with three rows answers two get next.
 */
static void test_get_next(void)
{
	uint8_t get_empty[2] = { 0x00, 0x80 };
	uint8_t get_rows[2] = { 0x04, 0x00 };
	uint8_t next[4] = { 0x00, 0x80, 0x00, 0x00 };
	uint16_t tci = 0x0500;

	CHECK_EQ(request(tci++, OMCI_MT_GET, ME_CLASS_MCAST_GEM_IWTP, 5,
			 get_empty, sizeof(get_empty), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(omci_get_u32(reply_contents() + 3), 0);

	CHECK_EQ(request(tci++, OMCI_MT_GET_NEXT, ME_CLASS_MCAST_GEM_IWTP, 5,
			 next, sizeof(next), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	next[3] = 1;
	CHECK_EQ(request(tci++, OMCI_MT_GET_NEXT, ME_CLASS_MCAST_GEM_IWTP, 5,
			 next, sizeof(next), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);
	next[2] = 0xff;
	next[3] = 0xff;
	CHECK_EQ(request(tci++, OMCI_MT_GET_NEXT, ME_CLASS_MCAST_GEM_IWTP, 5,
			 next, sizeof(next), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);
	CHECK_EQ(request_ext(tci++, OMCI_MT_GET_NEXT, ME_CLASS_MCAST_GEM_IWTP,
			     5, next, sizeof(next)), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);
	next[2] = 0;
	next[3] = 1;
	CHECK_EQ(request_ext(tci++, OMCI_MT_GET_NEXT, ME_CLASS_MCAST_GEM_IWTP,
			     5, next, sizeof(next)), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);

	CHECK_EQ(request(tci++, OMCI_MT_GET, ME_CLASS_EVTOCD, 0x0101, get_rows,
			 sizeof(get_rows), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(omci_get_u32(reply_contents() + 3), 3 * EVTOCD_ROW_SIZE);
	next[0] = 0x04;
	next[1] = 0x00;
	next[3] = 0;
	CHECK_EQ(request(tci++, OMCI_MT_GET_NEXT, ME_CLASS_EVTOCD, 0x0101, next,
			 sizeof(next), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	next[3] = 1;
	CHECK_EQ(request(tci++, OMCI_MT_GET_NEXT, ME_CLASS_EVTOCD, 0x0101, next,
			 sizeof(next), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	next[3] = 2;
	CHECK_EQ(request(tci++, OMCI_MT_GET_NEXT, ME_CLASS_EVTOCD, 0x0101, next,
			 sizeof(next), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);
}

/**
 * alarm_count - run get all alarms
 * @tci: the TCI of the command
 * @mode: 0 to include instances under ARC, 1 to leave them out
 *
 * Return: the number of get all alarms next commands the ONU announces.
 */
static unsigned int alarm_count(uint16_t tci, uint8_t mode)
{
	CHECK_EQ(request(tci, OMCI_MT_GET_ALL_ALARMS, ME_CLASS_ONU_DATA, 0,
			 &mode, 1, true), 1);
	return omci_get_u16(reply_contents());
}

/**
 * test_arc - alarm-reporting control on ANI-G
 *
 * ARC suppresses the alarm; get all alarms mode 1 leaves the instance
 * out, a reserved bit of the mode does not. The interval runs from the
 * clear of the last alarm and its expiry sends an attribute value change
 * of ARC 0 (ITU-T G.988 clause A.1.4.3), then the clear that the OLT did
 * not see: its last get all alarms reported the alarm active.
 */
static void test_arc(void)
{
	struct mib_inst *ani = mib_inst_find(&omci.mib, ME_CLASS_ANI_G, 0x8001);
	uint8_t arc[4] = { 0x01, 0x80, 1, 2 };

	omci_omcc_set(&omci, false);
	omci_omcc_set(&omci, true);
	queue_drain();
	CHECK_EQ(request(0x0f40, OMCI_MT_SET, ME_CLASS_ANI_G, 0x8001, arc,
			 sizeof(arc), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK(notify_arc_active(ani));

	omci_alarm_set(&omci, ani, 5, true);
	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 0);
	CHECK_EQ(alarm_count(0x0f41, 0), 1);
	CHECK_EQ(alarm_count(0x0f42, 1), 0);
	CHECK_EQ(alarm_count(0x0f43, 2), 1);

	omci_alarm_set(&omci, ani, 5, false);
	CHECK_EQ(ani->arc_deadline, mock.now + 2 * 60000);
	tx_clear();
	mock.now += 2 * 60000 - 1;
	omci_poll(&omci);
	CHECK_EQ(mock.tx_count, 0);
	mock.now += 1;
	omci_poll(&omci);
	CHECK(!notify_arc_active(ani));
	CHECK_EQ(mock.tx_count, 2);
	CHECK_EQ(mock.tx[0][2], OMCI_MT_AVC);
	CHECK_EQ(omci_get_u16(mock.tx[0] + 4), ME_CLASS_ANI_G);
	CHECK_EQ(omci_get_u16(mock.tx[0] + OMCI_BASELINE_HEADER), 0x0100);
	CHECK_EQ(mock.tx[0][OMCI_BASELINE_HEADER + 2], 0);
	CHECK_EQ(last_tx()[2], OMCI_MT_ALARM);
	CHECK_EQ(omci_get_u16(last_tx() + 4), ME_CLASS_ANI_G);
	CHECK(!omci_alarms_active(ani));
	CHECK(!memcmp(last_tx() + OMCI_BASELINE_HEADER, ani->alarms,
		      MIB_ALARM_BYTES));
}

/**
 * ani_g_arc_set - enable or disable alarm-reporting control on ANI-G
 * @tci: the TCI of the Set
 * @enable: 1 to enable ARC with an interval that never expires, 0 to
 *          disable it
 */
static void ani_g_arc_set(uint16_t tci, uint8_t enable)
{
	uint8_t set[4] = { 0x01, 0x80, enable, OMCI_ARC_NEVER };

	CHECK_EQ(request(tci, OMCI_MT_SET, ME_CLASS_ANI_G, 0x8001, set,
			 sizeof(set), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
}

/**
 * alarms_sent - flush the queue and count the alarm messages of ANI-G
 *
 * Return: the number of alarm messages sent for ANI-G 0x8001.
 */
static unsigned int alarms_sent(void)
{
	unsigned int i, count = 0;

	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	for (i = 0; i < mock.tx_count; i++) {
		if (mock.tx[i][2] == OMCI_MT_ALARM &&
		    omci_get_u16(mock.tx[i] + 4) == ME_CLASS_ANI_G)
			count++;
	}
	return count;
}

/**
 * test_alarm_resume - the end of a suppression reports what the OLT missed
 *
 * An alarm the OLT received before a lock is not reported again at the
 * unlock; a clear held by the lock is. After a get all alarms that
 * included the instance, the end of ARC reports nothing; after one that
 * left it out (mode 1), it reports the alarm (ITU-T G.988 clauses A.1.4.2,
 * A.1.4.3 and A.1.6).
 */
static void test_alarm_resume(void)
{
	struct mib_inst *ani = mib_inst_find(&omci.mib, ME_CLASS_ANI_G, 0x8001);

	queue_drain();
	omci_alarm_set(&omci, ani, 4, true);
	CHECK_EQ(alarms_sent(), 1);

	onu_g_admin_set(0x0f70, 1);
	onu_g_admin_set(0x0f71, 0);
	CHECK_EQ(alarms_sent(), 0);

	onu_g_admin_set(0x0f72, 1);
	omci_alarm_set(&omci, ani, 4, false);
	CHECK_EQ(alarms_sent(), 0);
	onu_g_admin_set(0x0f73, 0);
	CHECK_EQ(alarms_sent(), 1);
	CHECK(last_tx() && last_tx()[OMCI_BASELINE_HEADER] == 0);

	ani_g_arc_set(0x0f74, 1);
	omci_alarm_set(&omci, ani, 6, true);
	CHECK_EQ(alarms_sent(), 0);
	CHECK_EQ(alarm_count(0x0f75, 0), 1);
	ani_g_arc_set(0x0f76, 0);
	CHECK_EQ(alarms_sent(), 0);

	ani_g_arc_set(0x0f77, 1);
	omci_alarm_set(&omci, ani, 6, false);
	omci_alarm_set(&omci, ani, 5, true);
	CHECK_EQ(alarm_count(0x0f78, 1), 0);
	ani_g_arc_set(0x0f79, 0);
	CHECK_EQ(alarms_sent(), 1);
	CHECK(last_tx() && last_tx()[OMCI_BASELINE_HEADER] == 0x04);

	omci_alarms_clear(&omci, ani);
	queue_drain();
}

/**
 * test_lock - an administratively locked PPTP sends no notification
 *
 * The unlock sends the alarm held during the lock (ITU-T G.988 clause
 * A.1.6).
 */
static void test_lock(void)
{
	struct mib_inst *uni;
	uint8_t lock[3] = { 0x08, 0x00, 1 };

	seed_inst(&omci, ME_CLASS_PPTP_ETH_UNI, 0x0101);
	uni = mib_inst_find(&omci.mib, ME_CLASS_PPTP_ETH_UNI, 0x0101);
	CHECK(uni);
	if (!uni)
		return;

	queue_drain();
	CHECK_EQ(request(0x0f50, OMCI_MT_SET, ME_CLASS_PPTP_ETH_UNI, 0x0101,
			 lock, sizeof(lock), true), 1);
	CHECK(notify_locked(&omci, uni));
	omci_alarm_set(&omci, uni, 0, true);
	omci_avc(&omci, uni, 6);
	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 0);

	lock[2] = 0;
	CHECK_EQ(request(0x0f51, OMCI_MT_SET, ME_CLASS_PPTP_ETH_UNI, 0x0101,
			 lock, sizeof(lock), true), 1);
	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 1);
	CHECK_EQ(last_tx()[2], OMCI_MT_ALARM);
	CHECK_EQ(last_tx()[OMCI_BASELINE_HEADER], 0x80);

	omci_alarm_set(&omci, uni, 0, false);
	queue_drain();
	mib_inst_delete(&omci.mib, uni);
}

static void test_suppress_dependent(void)
{
	uint8_t pack_lock[3] = { 0x04, 0x00, 1 };
	uint8_t holder_arc[4] = { 0x01, 0x80, 1, OMCI_ARC_NEVER };
	struct mib_inst *holder, *pack, *uni, *uni_g, *pm;

	seed_inst(&omci, ME_CLASS_CARDHOLDER, 0x0101);
	seed_inst(&omci, ME_CLASS_CIRCUIT_PACK, 0x0101);
	seed_inst(&omci, ME_CLASS_PPTP_ETH_UNI, 0x0101);
	seed_inst(&omci, ME_CLASS_UNI_G, 0x0101);
	seed_inst(&omci, ME_CLASS_ETH_PM, 0x0101);
	holder = mib_inst_find(&omci.mib, ME_CLASS_CARDHOLDER, 0x0101);
	pack = mib_inst_find(&omci.mib, ME_CLASS_CIRCUIT_PACK, 0x0101);
	uni = mib_inst_find(&omci.mib, ME_CLASS_PPTP_ETH_UNI, 0x0101);
	uni_g = mib_inst_find(&omci.mib, ME_CLASS_UNI_G, 0x0101);
	pm = mib_inst_find(&omci.mib, ME_CLASS_ETH_PM, 0x0101);
	CHECK(holder && pack && uni && uni_g && pm);
	if (!holder || !pack || !uni || !uni_g || !pm)
		return;

	queue_drain();
	CHECK_EQ(request(0x0f90, OMCI_MT_SET, ME_CLASS_CIRCUIT_PACK, 0x0101,
			 pack_lock, sizeof(pack_lock), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK(notify_locked(&omci, uni));
	CHECK(notify_locked(&omci, uni_g));
	CHECK(notify_locked(&omci, pm));
	CHECK(!notify_locked(&omci, holder));
	omci_alarm_set(&omci, uni, 0, true);
	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 0);

	pack_lock[2] = 0;
	CHECK_EQ(request(0x0f91, OMCI_MT_SET, ME_CLASS_CIRCUIT_PACK, 0x0101,
			 pack_lock, sizeof(pack_lock), true), 1);
	CHECK(!notify_locked(&omci, uni));
	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 1);
	CHECK_EQ(last_tx()[2], OMCI_MT_ALARM);
	CHECK_EQ(omci_get_u16(last_tx() + 4), ME_CLASS_PPTP_ETH_UNI);
	CHECK_EQ(last_tx()[OMCI_BASELINE_HEADER], 0x80);

	CHECK_EQ(request(0x0f92, OMCI_MT_SET, ME_CLASS_CARDHOLDER, 0x0101,
			 holder_arc, sizeof(holder_arc), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK(notify_arc_suppressed(&omci, uni));
	CHECK(notify_arc_suppressed(&omci, pm));
	CHECK(!notify_arc_active(uni));
	CHECK_EQ(alarm_count(0x0f94, 0) - alarm_count(0x0f95, 1), 1);
	omci_alarm_set(&omci, uni, 0, false);
	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 0);

	holder_arc[2] = 0;
	CHECK_EQ(request(0x0f93, OMCI_MT_SET, ME_CLASS_CARDHOLDER, 0x0101,
			 holder_arc, sizeof(holder_arc), true), 1);
	CHECK(!notify_arc_suppressed(&omci, uni));
	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 1);
	CHECK_EQ(last_tx()[2], OMCI_MT_ALARM);
	CHECK_EQ(omci_get_u16(last_tx() + 4), ME_CLASS_PPTP_ETH_UNI);
	CHECK_EQ(last_tx()[OMCI_BASELINE_HEADER], 0);

	queue_drain();
	mib_inst_delete(&omci.mib, pm);
	mib_inst_delete(&omci.mib, uni_g);
	mib_inst_delete(&omci.mib, uni);
	mib_inst_delete(&omci.mib, pack);
	mib_inst_delete(&omci.mib, holder);
}

/**
 * test_queued_suppressed - a suppression that starts after the queue holds
 *			    back what is queued
 *
 * An alarm queued before the OLT sets ARC is not sent and takes no
 * sequence number; the end of ARC reports it. An attribute value change
 * queued before a lock is dropped (ITU-T G.988 clauses A.1.4.1, A.1.4.3
 * and A.1.6).
 */
static void test_queued_suppressed(void)
{
	struct mib_inst *ani = mib_inst_find(&omci.mib, ME_CLASS_ANI_G, 0x8001);
	uint8_t lock[3] = { 0x08, 0x00, 1 };
	struct mib_inst *uni;
	uint8_t seq;

	queue_drain();
	seq = omci.alarm_seq;
	omci_alarm_set(&omci, ani, 4, true);
	ani_g_arc_set(0x0f58, 1);
	CHECK_EQ(alarms_sent(), 0);
	CHECK_EQ(omci.alarm_seq, seq);
	ani_g_arc_set(0x0f59, 0);
	CHECK_EQ(alarms_sent(), 1);
	CHECK_EQ(omci.alarm_seq, seq == 255 ? 1 : seq + 1);
	omci_alarm_set(&omci, ani, 4, false);
	queue_drain();

	seed_inst(&omci, ME_CLASS_PPTP_ETH_UNI, 0x0102);
	uni = mib_inst_find(&omci.mib, ME_CLASS_PPTP_ETH_UNI, 0x0102);
	CHECK(uni);
	if (!uni)
		return;
	omci_avc(&omci, uni, 6);
	CHECK_EQ(request(0x0f5a, OMCI_MT_SET, ME_CLASS_PPTP_ETH_UNI, 0x0102,
			 lock, sizeof(lock), true), 1);
	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 0);
	lock[2] = 0;
	CHECK_EQ(request(0x0f5b, OMCI_MT_SET, ME_CLASS_PPTP_ETH_UNI, 0x0102,
			 lock, sizeof(lock), true), 1);
	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 0);
	mib_inst_delete(&omci.mib, uni);
}

/**
 * test_latches - the lifetime of table latches
 *
 * A latch lives 60 s after the last get next (ITU-T G.988 clause A.1.2);
 * a ninth latch evicts the one that expires first.
 */
static void test_latches(void)
{
	uint8_t get_rows[2] = { 0x04, 0x00 };
	uint8_t next[4] = { 0x04, 0x00, 0x00, 0x00 };
	struct mib_inst *evtocd[OMCI_LATCH_MAX + 1];
	unsigned int i;

	CHECK_EQ(request(0x0f60, OMCI_MT_GET, ME_CLASS_EVTOCD, 0x0101, get_rows,
			 sizeof(get_rows), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	mock.now += OMCI_LATCH_TIMEOUT_MS - 1;
	omci_poll(&omci);
	CHECK_EQ(request(0x0f61, OMCI_MT_GET_NEXT, ME_CLASS_EVTOCD, 0x0101,
			 next, sizeof(next), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	mock.now += OMCI_LATCH_TIMEOUT_MS;
	omci_poll(&omci);
	CHECK_EQ(request(0x0f62, OMCI_MT_GET_NEXT, ME_CLASS_EVTOCD, 0x0101,
			 next, sizeof(next), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PROCESSING_ERROR);

	for (i = 0; i <= OMCI_LATCH_MAX; i++) {
		seed_inst(&omci, ME_CLASS_EVTOCD, 0x0f00 + i);
		evtocd[i] = mib_inst_find(&omci.mib, ME_CLASS_EVTOCD,
					  0x0f00 + i);
		CHECK_EQ(latch_set(&omci, evtocd[i], EVTOCD_ATTR_ROWS), 0);
		mock.now++;
	}
	CHECK(!latch_find(&omci, ME_CLASS_EVTOCD, 0x0f00, EVTOCD_ATTR_ROWS));
	for (i = 1; i <= OMCI_LATCH_MAX; i++)
		CHECK(latch_find(&omci, ME_CLASS_EVTOCD, 0x0f00 + i,
				 EVTOCD_ATTR_ROWS));
	for (i = 0; i <= OMCI_LATCH_MAX; i++) {
		latch_drop(&omci, ME_CLASS_EVTOCD, 0x0f00 + i);
		mib_inst_delete(&omci.mib, evtocd[i]);
	}
}

/**
 * test_mib_reset - MIB reset keeps the instances of the ONU only
 *
 * The GEM port network CTP the OLT created goes; ONU-G stays. The MIB
 * data sync is 0; refusals are logged again.
 */
static void test_mib_reset(void)
{
	unsigned int warnings = refusal_take(0x6f);

	CHECK(mib_inst_find(&omci.mib, 268, 2));
	CHECK_EQ(request(0x70, OMCI_MT_MIB_RESET, 2, 0, NULL, 0, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK(!mib_inst_find(&omci.mib, 268, 2));
	CHECK(mib_inst_find(&omci.mib, 256, 0));
	CHECK_EQ(mib_mds_get(&omci.mib), 0);
	CHECK_EQ(mock.resets, 1);
	CHECK_EQ(omci.stats.mib_resets, 1);
	CHECK_EQ(refusal_take(0x71), warnings + 1);
}

static void test_mib_reset_notify(void)
{
	struct mib_inst *onu = mib_inst_find(&omci.mib, ME_CLASS_ONU_G, 0);
	struct mib_inst *ani = mib_inst_find(&omci.mib, ME_CLASS_ANI_G, 0x8001);
	uint8_t contents[OMCI_BASELINE_CONTENTS] = { 0x07, 0x01 };
	unsigned int resets = mock.resets;

	queue_drain();
	omci_avc(&omci, onu, 8);
	omci_alarm_set(&omci, ani, 1, true);
	CHECK_EQ(omci_test_result(&omci, ME_CLASS_ANI_G, 0x8001, 0x0e20, false,
				  contents, sizeof(contents)), 0);
	CHECK_EQ(omci.notify_count, 3);
	CHECK_EQ(request(0x0e21, OMCI_MT_MIB_RESET, 2, 0, NULL, 0, true), 1);
	CHECK_EQ(mock.resets, resets + 1);
	CHECK_EQ(omci.notify_count, 1);
	tx_clear();
	CHECK_EQ(omci_flush(&omci), 0);
	CHECK_EQ(mock.tx_count, 1);
	CHECK_EQ(last_tx()[2], OMCI_MT_TEST_RESULT);
	CHECK_EQ(omci_get_u16(last_tx()), 0x0e20);
	CHECK_MEM(reply_contents(), contents, sizeof(contents));
}

/**
 * pm_instance_create - create threshold data 1 and GEM port PM instance 2
 * @tci: the TCI of the first create; the second uses the next
 */
static void pm_instance_create(uint16_t tci)
{
	uint8_t threshold[28] = { 0, 0, 0, 5 };
	uint8_t pm_create[2] = { 0, 1 };

	CHECK_EQ(request(tci, OMCI_MT_CREATE, 273, 1, threshold,
			 sizeof(threshold), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(request(tci + 1, OMCI_MT_CREATE, 341, 2, pm_create,
			 sizeof(pm_create), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
}

/**
 * pm_counters_pass_threshold - raise two counters past the threshold
 *
 * Counters 3 and 7 grow by 6 over a threshold of 5; a sample follows.
 */
static void pm_counters_pass_threshold(void)
{
	mock.gem_counters[3] += 6;
	mock.gem_counters[7] += 6;
	pm_sample_take();
}

/**
 * pm_alarm_sent - whether the last sample sent TCA 1 of ME 341
 *
 * Return: true when the mock holds one alarm of ME 341 with the first bit
 * set.
 */
static bool pm_alarm_sent(void)
{
	const uint8_t *pdu = last_tx();

	return mock.tx_count == 1 && pdu[2] == OMCI_MT_ALARM &&
	       omci_get_u16(pdu + 4) == 341 &&
	       pdu[OMCI_BASELINE_HEADER] == 0x40;
}

/**
 * test_pm_tca_at_boundary - a TCA crossed in the last sample is reported
 *
 * The counter passes the threshold after the last sample of an interval.
 * The interval end raises the TCA and clears it: two alarm messages go
 * out, the raise first (ITU-T G.988 clause I.4).
 */
static void test_pm_tca_at_boundary(void)
{
	const unsigned int seq = OMCI_BASELINE_HEADER + MIB_ALARM_BYTES + 3;

	memset(mock.gem_counters, 0, sizeof(mock.gem_counters));
	mock.gem_source = true;
	pm_instance_create(0x0980);
	pm_sample_take();

	tx_clear();
	mock.gem_counters[7] += 6;
	omci.pm.interval_start = mock.now - PM_INTERVAL_MS + 1;
	mock.now += 1;
	omci_poll(&omci);
	CHECK_EQ(mock.tx_count, 2);
	CHECK_EQ(mock.tx[0][2], OMCI_MT_ALARM);
	CHECK_EQ(omci_get_u16(mock.tx[0] + 4), 341);
	CHECK_EQ(mock.tx[0][OMCI_BASELINE_HEADER], 0x40);
	CHECK_EQ(mock.tx[1][2], OMCI_MT_ALARM);
	CHECK_EQ(mock.tx[1][OMCI_BASELINE_HEADER], 0x00);
	CHECK_EQ(mock.tx[1][seq], mock.tx[0][seq] % 255 + 1);

	CHECK_EQ(request(0x0982, OMCI_MT_DELETE, 341, 2, NULL, 0, true), 1);
	CHECK_EQ(request(0x0983, OMCI_MT_DELETE, 273, 1, NULL, 0, true), 1);
	mock.gem_source = false;
}

/**
 * test_mib_reset_pm - a MIB reset clears the PM history and the TCAs
 *
 * After the reset a new instance with the same id starts with an empty
 * history and raises its TCA again.
 */
static void test_mib_reset_pm(void)
{
	uint8_t get_history[2] = { 0xbc, 0x00 };
	const uint8_t *contents;

	memset(mock.gem_counters, 0, sizeof(mock.gem_counters));
	mock.gem_source = true;
	pm_instance_create(0x0900);
	pm_sample_take();
	mock.gem_counters[3] = 4;
	mock.now += PM_INTERVAL_MS;
	omci_poll(&omci);

	CHECK_EQ(request(0x0902, OMCI_MT_GET, 341, 2, get_history, 2, true), 1);
	contents = reply_contents();
	CHECK(contents[3] != 0);
	CHECK_EQ(omci_get_u32(contents + 4), 4);

	tx_clear();
	pm_sample_take();
	pm_counters_pass_threshold();
	CHECK(pm_alarm_sent());

	CHECK_EQ(request(0x0903, OMCI_MT_MIB_RESET, 2, 0, NULL, 0, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	pm_instance_create(0x0904);

	CHECK_EQ(request(0x0906, OMCI_MT_GET, 341, 2, get_history, 2, true), 1);
	contents = reply_contents();
	CHECK_EQ(contents[0], OMCI_RESULT_OK);
	CHECK(omci.pm.interval_end_time != 0);
	CHECK_EQ(contents[3], omci.pm.interval_end_time);
	CHECK_EQ(omci_get_u32(contents + 4), 0);

	tx_clear();
	pm_sample_take();
	CHECK_EQ(mock.tx_count, 0);
	pm_counters_pass_threshold();
	CHECK(pm_alarm_sent());

	CHECK_EQ(request(0x0907, OMCI_MT_DELETE, 341, 2, NULL, 0, true), 1);
	CHECK_EQ(request(0x0908, OMCI_MT_DELETE, 273, 1, NULL, 0, true), 1);
	mock.gem_source = false;
}

/**
 * image_valid_after_reset - the valid attribute of image 1 after a MIB reset
 * @tci: the transaction id of the MIB reset
 *
 * Return: attribute 4 of software image 1.
 */
static uint64_t image_valid_after_reset(uint16_t tci)
{
	CHECK_EQ(request(tci, OMCI_MT_MIB_RESET, 2, 0, NULL, 0, true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	return mib_attr_uint(mib_inst_find(&omci.mib, 7, 1), SW_IMAGE_VALID);
}

/**
 * test_mib_reset_image - a MIB reset keeps a checked image valid
 *
 * The image keeps its version too. A start of size 0 on the checked image
 * is refused and leaves it valid across the next MIB reset too.
 */
static void test_mib_reset_image(void)
{
	uint8_t start[5] = { 0, 0, 0, 0, 0 };
	uint16_t tci = 0x0e20;
	uint8_t end[8];

	swdl_one_section(&tci, end);
	omci_swdl_verified(&omci, 1, true, T_IMAGE_VERSION);
	CHECK_EQ(request(tci++, OMCI_MT_END_SW_DOWNLOAD, 7, 1, end, sizeof(end),
			 true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(image_valid_after_reset(tci++), 1);
	CHECK_MEM(mib_attr_ptr(mib_inst_find(&omci.mib, 7, 1),
			       SW_IMAGE_VERSION), T_IMAGE_VERSION,
		  SW_IMAGE_VERSION_LEN);
	CHECK_EQ(request(tci++, OMCI_MT_START_SW_DOWNLOAD, 7, 1, start,
			 sizeof(start), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_PARAMETER_ERROR);
	CHECK_EQ(image_valid_after_reset(tci++), 1);

	swdl_one_section(&tci, end);
	swdl_free(&omci);
	CHECK_EQ(image_valid_after_reset(tci++), 0);
}

/**
 * test_seed_cardholder - the cardholders and circuit packs seed the initial
 *			  values of ITU-T G.988 clauses 9.1.5 and 9.1.6
 */
static void test_seed_cardholder(void)
{
	struct mib_inst *holder, *pack;
	struct omci seeded;

	memset(&seed_cfg, 0, sizeof(seed_cfg));
	seed_cfg.n_uni = 1;
	snprintf(seed_cfg.equipment_id, sizeof(seed_cfg.equipment_id), "ONT-1");
	CHECK_EQ(omci_init(&seeded, &seed_ops, &mock), 0);
	holder = mib_inst_find(&seeded.mib, ME_CLASS_CARDHOLDER,
			       SEED_CARDHOLDER(SEED_SLOT_ETH));
	CHECK(holder);
	if (holder) {
		CHECK_EQ(mib_attr_uint(holder, 1),
			 CIRCUIT_PACK_TYPE_10_100_1000);
		CHECK_EQ(mib_attr_uint(holder, 3), 0);
		CHECK_MEM(mib_attr_ptr(holder, 4), T_SPACES, 20);
		CHECK_MEM(mib_attr_ptr(holder, 5), "ONT-1" T_SPACES, 20);
	}
	pack = mib_inst_find(&seeded.mib, ME_CLASS_CIRCUIT_PACK,
			     SEED_CARDHOLDER(SEED_SLOT_ETH));
	CHECK(pack);
	if (pack)
		CHECK_MEM(mib_attr_ptr(pack, 9), "ONT-1" T_SPACES, 20);
	omci_free(&seeded);

	seed_cfg.equipment_id[0] = 0;
	CHECK_EQ(omci_init(&seeded, &seed_ops, &mock), 0);
	holder = mib_inst_find(&seeded.mib, ME_CLASS_CARDHOLDER,
			       SEED_CARDHOLDER(SEED_SLOT_PON));
	CHECK(holder);
	if (holder) {
		CHECK_EQ(mib_attr_uint(holder, 3), 0);
		CHECK_MEM(mib_attr_ptr(holder, 5), T_SPACES, 20);
	}
	pack = mib_inst_find(&seeded.mib, ME_CLASS_CIRCUIT_PACK,
			     SEED_CARDHOLDER(SEED_SLOT_PON));
	CHECK(pack);
	if (pack)
		CHECK_MEM(mib_attr_ptr(pack, 9), T_SPACES, 20);
	omci_free(&seeded);
}

static void test_seed_iphost_identifier(void)
{
	static const uint8_t null_id[25];
	struct mib_inst *host;
	struct omci seeded;

	memset(&seed_cfg, 0, sizeof(seed_cfg));
	seed_cfg.n_uni = 1;
	seed_cfg.n_iphost = 1;
	snprintf(seed_cfg.model, sizeof(seed_cfg.model), "ONT-1");
	CHECK_EQ(omci_init(&seeded, &seed_ops, &mock), 0);
	host = mib_inst_find(&seeded.mib, ME_CLASS_IP_HOST, 1);
	CHECK(host);
	if (host)
		CHECK_MEM(mib_attr_ptr(host, 3), null_id, sizeof(null_id));
	omci_free(&seeded);
}

static void test_seed_queue_totals(void)
{
	struct mib_inst *onu2, *pack;
	struct omci seeded;

	memset(&seed_cfg, 0, sizeof(seed_cfg));
	seed_cfg.n_uni = 1;
	CHECK_EQ(omci_init(&seeded, &seed_ops, &mock), 0);
	onu2 = mib_inst_find(&seeded.mib, ME_CLASS_ONU2_G, 0);
	pack = mib_inst_find(&seeded.mib, ME_CLASS_CIRCUIT_PACK,
			     SEED_CARDHOLDER(SEED_SLOT_PON));
	CHECK(onu2);
	CHECK(pack);
	if (onu2 && pack) {
		CHECK_EQ(mib_attr_uint(onu2, 6),
			 seed_caps.max_tconts * SEED_QUEUES_PER_PORT);
		CHECK_EQ(mib_attr_uint(onu2, 7), seed_caps.max_tconts);
		CHECK_EQ(mib_attr_uint(pack, 11), seed_caps.max_tconts);
		CHECK_EQ(mib_attr_uint(pack, 12), 0);
		CHECK_EQ(mib_attr_uint(pack, 13), 0);
	}
	omci_free(&seeded);
}

/**
 * test_seed_veip_uni_g - the VEIP has a UNI-G of its id
 *
 * ITU-T G.988 clause 9.12.1 and Appendix II.2 item 6. A board without a
 * VEIP has neither.
 */
static void test_seed_veip_uni_g(void)
{
	struct mib_inst *unig;
	struct omci seeded;

	memset(&seed_cfg, 0, sizeof(seed_cfg));
	seed_cfg.veip = true;
	CHECK_EQ(omci_init(&seeded, &seed_ops, &mock), 0);
	CHECK(mib_inst_find(&seeded.mib, ME_CLASS_VEIP, SEED_VEIP));
	unig = mib_inst_find(&seeded.mib, ME_CLASS_UNI_G, SEED_VEIP);
	CHECK(unig);
	if (unig) {
		CHECK_EQ(mib_attr_uint(unig, 1), 0);
		CHECK_EQ(mib_attr_uint(unig, 2), 0);
	}
	omci_free(&seeded);

	seed_cfg.veip = false;
	CHECK_EQ(omci_init(&seeded, &seed_ops, &mock), 0);
	CHECK(!mib_inst_find(&seeded.mib, ME_CLASS_UNI_G, SEED_VEIP));
	omci_free(&seeded);
}

/**
 * test_seed_connectivity - ONU2-G advertises the connectivity models of
 *			    bits 1 to 7 of ITU-T G.988 clause 9.1.2
 */
static void test_seed_connectivity(void)
{
	static const uint8_t models[2] = { 0x00, 0x7f };
	struct mib_inst *onu2;
	struct omci seeded;

	memset(&seed_cfg, 0, sizeof(seed_cfg));
	CHECK_EQ(omci_init(&seeded, &seed_ops, &mock), 0);
	onu2 = mib_inst_find(&seeded.mib, ME_CLASS_ONU2_G, 0);
	CHECK(onu2);
	if (onu2)
		CHECK_MEM(mib_attr_ptr(onu2, 11), models, sizeof(models));
	omci_free(&seeded);
}

static uint64_t t_seed_gem_ports(uint32_t max_gems)
{
	struct seed_caps caps = seed_caps;
	struct mib_inst *onu2;
	struct omci seeded;
	uint64_t ports;

	caps.max_gems = max_gems;
	memset(&seed_cfg, 0, sizeof(seed_cfg));
	CHECK_EQ(omci_init(&seeded, &seed_ops, &mock), 0);
	mib_clear(&seeded.mib);
	seed_mib(&seeded, &seed_cfg, &caps);
	onu2 = mib_inst_find(&seeded.mib, ME_CLASS_ONU2_G, 0);
	ports = mib_attr_uint(onu2, 9);
	omci_free(&seeded);
	return ports;
}

static void test_seed_gem_ports(void)
{
	CHECK_EQ(t_seed_gem_ports(32), 32);
	CHECK_EQ(t_seed_gem_ports(MODEL_GEM_MAX), MODEL_GEM_MAX);
	CHECK_EQ(t_seed_gem_ports(MODEL_GEM_MAX + 1), MODEL_GEM_MAX);
	CHECK_EQ(t_seed_gem_ports(4094), MODEL_GEM_MAX);
}

/**
 * test_seed_scheduling - the T-CONT is strict, its scheduler WRR, its
 *			  queues point at no scheduler
 *
 * The opposite policies of ITU-T G.988 Appendix II.3.3.1 and the null
 * default of the traffic scheduler pointer of clause 9.2.10.
 */
static void test_seed_scheduling(void)
{
	struct mib_inst *tcont, *sched, *queue;
	struct omci seeded;
	unsigned int i;

	memset(&seed_cfg, 0, sizeof(seed_cfg));
	CHECK_EQ(omci_init(&seeded, &seed_ops, &mock), 0);
	for (i = 0; i < seed_caps.max_tconts; i++) {
		tcont = mib_inst_find(&seeded.mib, ME_CLASS_TCONT,
				      SEED_TCONT(i));
		sched = mib_inst_find(&seeded.mib, ME_CLASS_TRAFFIC_SCHEDULER,
				      SEED_SCHEDULER(i));
		queue = mib_inst_find(&seeded.mib, ME_CLASS_PRIORITY_QUEUE,
				      SEED_QUEUE_US(i, 0));
		CHECK(tcont && sched && queue);
		if (!tcont || !sched || !queue)
			break;
		CHECK_EQ(mib_attr_uint(tcont, 3), 1);
		CHECK_EQ(mib_attr_uint(sched, 3), 2);
		CHECK_EQ(mib_attr_uint(queue, 7), 0);
	}
	omci_free(&seeded);
}

/**
 * test_seed_olt_g - OLT-G seeds spaces, which name no OLT vendor
 */
static void test_seed_olt_g(void)
{
	struct mib_inst *olt_g;
	struct omci seeded;

	memset(&seed_cfg, 0, sizeof(seed_cfg));
	CHECK_EQ(omci_init(&seeded, &seed_ops, &mock), 0);
	olt_g = mib_inst_find(&seeded.mib, ME_CLASS_OLT_G, 0);
	CHECK(olt_g);
	if (olt_g) {
		CHECK_MEM(mib_attr_ptr(olt_g, 1), T_SPACES, 4);
		CHECK_MEM(mib_attr_ptr(olt_g, 2), T_SPACES, 20);
		CHECK_MEM(mib_attr_ptr(olt_g, 3), T_OLT_G_VERSION, 14);
	}
	omci_free(&seeded);
}

/**
 * t_type_listed - whether the ME type table of a core lists a class
 * @seeded: the core
 * @class_id: the class
 *
 * Return: true when the OMCI managed entity has a row for @class_id.
 */
static bool t_type_listed(struct omci *seeded, uint16_t class_id)
{
	struct mib_inst *inst = mib_inst_find(&seeded->mib, ME_CLASS_OMCI, 0);
	uint8_t id[2];

	omci_set_u16(id, class_id);
	return inst && mib_row_find(inst, 1, id, sizeof(id));
}

static uint64_t t_onu_g_tc_options(struct omci *omci)
{
	struct mib_inst *onu_g = mib_inst_find(&omci->mib, ME_CLASS_ONU_G, 0);

	return onu_g ? mib_attr_uint(onu_g, 13) : UINT64_MAX;
}

/**
 * test_seed_tc_layer - the classes of the MIB follow the TC layer
 *
 * A G-PON device runs over ITU-T G.984.3: the enhanced security control,
 * the three PM classes of the XG-PON TC layer and the enhanced FEC PM are
 * neither seeded, nor listed in the ME type table, nor served. The PON
 * circuit pack names the mode, and the ONU-G reports the PON-ID maintenance.
 * Every other mode keeps them and reports no TC-layer option.
 */
static void test_seed_tc_layer(void)
{
	static const uint16_t g987[] = {
		ME_CLASS_ENHANCED_SECURITY, ME_CLASS_XGTC_PM,
		ME_CLASS_DS_MGMT_PM, ME_CLASS_US_MGMT_PM,
		ME_CLASS_ENHANCED_FEC_PM,
	};
	struct mib_inst *pack;
	struct omci seeded;
	unsigned int i;

	memset(&seed_cfg, 0, sizeof(seed_cfg));
	CHECK_EQ(omci_init(&seeded, &seed_ops, &mock), 0);
	CHECK_EQ(seeded.tc_layer, OMCI_TC_LAYER_G987);
	CHECK_EQ(t_onu_g_tc_options(&seeded), 0);
	CHECK(mib_inst_find(&seeded.mib, ME_CLASS_ENHANCED_SECURITY, 0));
	for (i = 0; i < ARRAY_SIZE(g987); i++) {
		CHECK(t_type_listed(&seeded, g987[i]));
		CHECK(omci_class_served(&seeded, me_class_find(g987[i])));
	}
	CHECK(t_type_listed(&seeded, ME_CLASS_FEC_PM));
	omci_free(&seeded);

	CHECK_EQ(omci_init(&seeded, &seed_gpon_ops, &mock), 0);
	CHECK_EQ(seeded.tc_layer, OMCI_TC_LAYER_G984);
	CHECK_EQ(t_onu_g_tc_options(&seeded), 0x0001);
	CHECK(!mib_inst_find(&seeded.mib, ME_CLASS_ENHANCED_SECURITY, 0));
	for (i = 0; i < ARRAY_SIZE(g987); i++) {
		CHECK(!t_type_listed(&seeded, g987[i]));
		CHECK(!omci_class_served(&seeded, me_class_find(g987[i])));
	}
	CHECK(t_type_listed(&seeded, ME_CLASS_FEC_PM));
	CHECK(t_type_listed(&seeded, ME_CLASS_GEM_CTP_PM));
	CHECK(omci_class_served(&seeded, me_class_find(ME_CLASS_ANI_G)));
	pack = mib_inst_find(&seeded.mib, ME_CLASS_CIRCUIT_PACK,
			     SEED_CARDHOLDER(SEED_SLOT_PON));
	CHECK(pack);
	if (pack)
		CHECK_EQ(mib_attr_uint(pack, 1), CIRCUIT_PACK_TYPE_GPON);
	omci_free(&seeded);
}

/**
 * test_seed_optional_absent - an optional class without a function in the
 * ONU is neither in the dictionary nor in the ME type table
 */
static void test_seed_optional_absent(void)
{
	static const uint16_t absent[] = {
		T_CLASS_TCP_UDP_CONFIG, T_CLASS_ONU_POWER_MGMT,
	};
	struct omci seeded;
	unsigned int i;

	memset(&seed_cfg, 0, sizeof(seed_cfg));
	CHECK_EQ(omci_init(&seeded, &seed_ops, &mock), 0);
	for (i = 0; i < ARRAY_SIZE(absent); i++) {
		CHECK(!me_class_find(absent[i]));
		CHECK(!t_type_listed(&seeded, absent[i]));
	}
	CHECK(t_type_listed(&seeded, ME_CLASS_IP_HOST));
	omci_free(&seeded);
}

static void test_pointer_values(void)
{
	uint8_t create[OMCI_BASELINE_CONTENTS] = { 0x00, 0x01, 0x01, 0x00, 0x00,
						   0x00, 0x07, 0xff, 0xff };
	uint8_t set_missing[4] = { 0x10, 0x00, 0x00, 0x09 };
	uint8_t set_null[4] = { 0x10, 0x00, 0xff, 0xff };
	struct mib_inst *limiter;

	fake_backend_reset();
	CHECK_EQ(request(0x1000, OMCI_MT_CREATE, ME_CLASS_DOT1_RATE_LIMITER, 1,
			 create, sizeof(create), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(fake_backend.logs[LOG_NOTICE], 1);
	CHECK(fake_log_has("Upstream broadcast rate pointer names Traffic "
			   "descriptor 0x0007, which does not exist"));
	limiter = mib_inst_find(&omci.mib, ME_CLASS_DOT1_RATE_LIMITER, 1);
	CHECK(limiter);
	if (!limiter)
		return;

	CHECK_EQ(request(0x1001, OMCI_MT_SET, ME_CLASS_DOT1_RATE_LIMITER, 1,
			 set_missing, sizeof(set_missing), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(mib_attr_uint(limiter, 4), 9);
	CHECK_EQ(fake_backend.logs[LOG_NOTICE], 2);

	CHECK_EQ(request(0x1002, OMCI_MT_SET, ME_CLASS_DOT1_RATE_LIMITER, 1,
			 set_null, sizeof(set_null), true), 1);
	CHECK_EQ(reply_contents()[0], OMCI_RESULT_OK);
	CHECK_EQ(fake_backend.logs[LOG_NOTICE], 2);
	mib_inst_delete(&omci.mib, limiter);
}

/**
 * main - run the core tests in order against one core
 *
 * Return: 0 when every check passed.
 */
int main(void)
{
	CHECK_EQ(omci_init(&omci, &mock_ops, &mock), 0);
	mock.now = 1000000;
	omci_omcc_set(&omci, true);

	test_reject_report();
	test_frame();
	test_create_set_get();
	test_duplicate();
	test_tx_refused();
	test_set_refused();
	test_delete();
	test_upload();
	test_upload_supported();
	test_count_refused();
	test_upload_other_set();
	test_upload_extended();
	test_upload_wide();
	test_upload_gp_buffer();
	test_alarms();
	test_sync_time_reboot();
	test_extended();
	test_notify_session();
	test_result_format();
	test_alarm_dropped();
	test_notify_requeue();
	test_onu_g_unlock();
	test_rx_counts();
	test_tca_attrs();
	test_tc_pm_classes();
	test_pm();
	test_pm_absent();
	test_pm_boundary();
	test_pm_create();
	test_pm_saturation();
	test_threshold_64_default();
	test_pm_accum_disable();
	test_pm_source_change();
	test_pm_port_change();
	test_pm_tca_disable();
	test_pm_threshold_class();
	test_pm_threshold_32_ones();
	test_pm_tci_filter();
	test_pm_continuous();
	test_swdl();
	test_swdl_mixed_sets();
	test_swdl_verify_timeout();
	test_swdl_abort_verifying();
	test_result_written();
	test_upload_pm();
	test_tables();
	test_set_table();
	test_set_table_ranges();
	test_tables_filter();
	test_tables_security();
	test_get_next();
	test_arc();
	test_alarm_resume();
	test_lock();
	test_suppress_dependent();
	test_queued_suppressed();
	test_latches();
	test_mib_reset();
	test_mib_reset_notify();
	test_pm_tca_at_boundary();
	test_mib_reset_pm();
	test_mib_reset_image();
	test_seed_cardholder();
	test_seed_iphost_identifier();
	test_seed_queue_totals();
	test_seed_veip_uni_g();
	test_seed_connectivity();
	test_seed_gem_ports();
	test_seed_scheduling();
	test_seed_olt_g();
	test_seed_tc_layer();
	test_seed_optional_absent();
	test_pointer_values();

	omci_free(&omci);
	return test_report("test-core");
}
