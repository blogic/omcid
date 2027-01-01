// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: test-security
 *
 * The enhanced security control of ITU-T G.988 clause 9.13.11 against a
 * mock OLT and a mock daemon: AES-CMAC against the vectors of RFC 4493;
 * the three steps of the OMCI authentication; the master session key
 * handed over after the response; the broadcast key table.
 */
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "omci/omci.h"
#include "test/fake_backend.h"
#include "test.h"

#define T_TX_MAX		16
#define T_SERIAL		"ADTN\x12\x34\x56\x78"
#define T_ONU_G_SERIAL		3
#define T_CHALLENGE_ROWS	2
#define T_CHALLENGE_LEN		(T_CHALLENGE_ROWS * OMCI_KEY_LEN)
#define T_ROW			17
#define T_BCAST_ROW		18
#define T_START_MS		1000000

/**
 * struct t_state - the mock daemon
 * @now: the clock in milliseconds
 * @tx: the PDUs the core sent since the last t_tx_clear()
 * @tx_count: the number of PDUs in @tx
 * @msk: the last master session key handed over
 * @msk_sets: the calls of the msk_set callback
 * @msk_tx: @tx_count at the last msk_set call
 * @msk_err: the return of the msk_set callback
 * @random_err: the return of the random callback
 * @random_next: the next byte the random callback writes
 * @bcast: the last key of each key index, by index
 * @bcast_held: whether an index holds a key, by index
 * @bcast_calls: the calls of the bcast_key_set callback
 * @bcast_last: the key index of the last bcast_key_set call
 * @bcast_err: the return of the bcast_key_set callback
 */
struct t_state {
	uint64_t now;
	uint8_t tx[T_TX_MAX][OMCI_PDU_MAX];
	unsigned int tx_count;
	uint8_t msk[OMCI_KEY_LEN];
	unsigned int msk_sets;
	unsigned int msk_tx;
	int msk_err;
	int random_err;
	uint8_t random_next;
	uint8_t bcast[SECURITY_BCAST_INDEX_LAST + 1][OMCI_KEY_LEN];
	bool bcast_held[SECURITY_BCAST_INDEX_LAST + 1];
	unsigned int bcast_calls;
	unsigned int bcast_last;
	int bcast_err;
};

static struct t_state t;
static struct omci omci;

static const uint8_t t_psk[OMCI_KEY_LEN] = {
	0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
	0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01,
};

static const uint8_t t_msk_constant[OMCI_KEY_LEN] = {
	0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93,
	0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93,
};

/**
 * t_now - the clock of the core
 * @omci: the core, unused
 *
 * Return: the time the test set.
 */
static uint64_t t_now(struct omci *omci)
{
	return t.now;
}

/**
 * t_tx - keep a PDU the core sends
 * @omci: the core, unused
 * @pdu: the message
 * @len: its length
 * @high: its priority, unused
 *
 * Return: 0.
 */
static int t_tx(struct omci *omci, const uint8_t *pdu, size_t len, bool high)
{
	if (t.tx_count < T_TX_MAX)
		memcpy(t.tx[t.tx_count], pdu, len);
	t.tx_count++;
	return 0;
}

/**
 * t_seed - the ONU-G with its serial number and the enhanced security
 * control instance
 * @omci: the core
 */
static void t_seed(struct omci *omci)
{
	struct mib_inst *inst;

	inst = mib_inst_create(&omci->mib, me_class_find(ME_CLASS_ONU_G), 0,
			       ME_CREATED_BY_ONU);
	if (inst)
		mib_attr_set(inst, T_ONU_G_SERIAL, T_SERIAL);
	mib_inst_create(&omci->mib, me_class_find(ME_CLASS_ENHANCED_SECURITY),
			0, ME_CREATED_BY_ONU);
}

/**
 * t_random - a random source the test can predict
 * @omci: the core, unused
 * @buf: filled with a counting pattern
 * @len: its length
 *
 * Return: @t.random_err.
 */
static int t_random(struct omci *omci, uint8_t *buf, size_t len)
{
	size_t i;

	if (t.random_err)
		return t.random_err;
	for (i = 0; i < len; i++)
		buf[i] = t.random_next++;
	return 0;
}

/**
 * t_msk_set - record the master session key the core hands over
 * @omci: the core, unused
 * @msk: the 16 key bytes
 *
 * Return: @t.msk_err.
 */
static int t_msk_set(struct omci *omci, const uint8_t *msk)
{
	t.msk_sets++;
	t.msk_tx = t.tx_count;
	if (t.msk_err)
		return t.msk_err;
	memcpy(t.msk, msk, OMCI_KEY_LEN);
	return 0;
}

/**
 * t_bcast_key_set - record a broadcast key
 * @omci: the core, unused
 * @index: the key index
 * @key: the 16 bytes, or NULL to clear the index
 *
 * Return: @t.bcast_err.
 */
static int t_bcast_key_set(struct omci *omci, unsigned int index,
			   const uint8_t *key)
{
	t.bcast_calls++;
	t.bcast_last = index;
	if (t.bcast_err)
		return t.bcast_err;
	if (index > SECURITY_BCAST_INDEX_LAST)
		return -EINVAL;
	t.bcast_held[index] = key != NULL;
	if (key)
		memcpy(t.bcast[index], key, OMCI_KEY_LEN);
	return 0;
}

static const struct omci_ops t_ops = {
	.now_ms = t_now,
	.tx = t_tx,
	.seed = t_seed,
	.random = t_random,
	.msk_set = t_msk_set,
	.bcast_key_set = t_bcast_key_set,
};

/**
 * t_setup - a new core with the security hooks and the test key
 */
static void t_setup(void)
{
	if (omci.ops)
		omci_free(&omci);
	memset(&t, 0, sizeof(t));
	t.now = T_START_MS;
	fake_backend_reset();
	CHECK_EQ(omci_init(&omci, &t_ops, &t), 0);
	CHECK_EQ(omci_hooks_register(&omci, &omci_security_ops), 0);
	omci_security_psk_set(&omci, t_psk);
	omci_omcc_set(&omci, true);
}

/**
 * t_inst - the enhanced security control instance
 *
 * Return: the instance.
 */
static struct mib_inst *t_inst(void)
{
	return mib_inst_find(&omci.mib, ME_CLASS_ENHANCED_SECURITY, 0);
}

/**
 * t_set - Set one attribute of the enhanced security control
 * @tci: the transaction id
 * @attr_num: the attribute
 * @value: its value or row, of the size of the attribute
 *
 * Return: the result of the response.
 */
static uint8_t t_set(uint16_t tci, unsigned int attr_num, const uint8_t *value)
{
	const struct me_attr *attr =
		me_class_attr(me_class_find(ME_CLASS_ENHANCED_SECURITY),
			      attr_num);
	struct omci_msg msg;

	omci_msg_init(&msg, false, tci, OMCI_MT_SET | OMCI_MT_AR,
		      ME_CLASS_ENHANCED_SECURITY, 0);
	omci_msg_put_u16(&msg, ME_ATTR_MASK(attr_num));
	omci_msg_put(&msg, value, attr->size);
	omci_msg_finish(&msg);
	t.tx_count = 0;
	omci_rx(&omci, msg.buf, msg.len);
	CHECK_EQ(t.tx_count, 1);
	return t.tx[0][OMCI_BASELINE_HEADER];
}

/**
 * t_set_u8 - Set a one-byte attribute
 * @tci: the transaction id
 * @attr_num: the attribute
 * @value: the value
 *
 * Return: the result of the response.
 */
static uint8_t t_set_u8(uint16_t tci, unsigned int attr_num, uint8_t value)
{
	return t_set(tci, attr_num, &value);
}

/**
 * t_poll - advance the clock by a second and poll the core
 *
 * The PDUs the core sent before are forgotten first.
 */
static void t_poll(void)
{
	t.tx_count = 0;
	t.now += 1000;
	omci_poll(&omci);
}

/**
 * t_avc_sent - whether a PDU of the last poll is an AVC of an attribute
 * @attr_num: the attribute
 * @value: the expected first value byte, or -1 for a table
 *
 * Return: true when one of the PDUs is that attribute value change.
 */
static bool t_avc_sent(unsigned int attr_num, int value)
{
	unsigned int i;

	for (i = 0; i < t.tx_count && i < T_TX_MAX; i++) {
		const uint8_t *pdu = t.tx[i];

		if (pdu[2] != OMCI_MT_AVC ||
		    omci_get_u16(pdu + 4) != ME_CLASS_ENHANCED_SECURITY ||
		    omci_get_u16(pdu + OMCI_BASELINE_HEADER) !=
		    ME_ATTR_MASK(attr_num))
			continue;
		if (value < 0 || pdu[OMCI_BASELINE_HEADER + 2] == value)
			return true;
	}
	return false;
}

/**
 * t_cmac - the AES-CMAC of up to four parts with the test key
 * @mac: the 16 bytes of the result
 * @parts: the parts, NULL ended
 * @lens: their lengths
 */
static void t_cmac(uint8_t *mac, const uint8_t *const *parts,
		   const size_t *lens)
{
	uint8_t msg[256];
	size_t len = 0;
	unsigned int i;

	for (i = 0; parts[i]; i++) {
		memcpy(msg + len, parts[i], lens[i]);
		len += lens[i];
	}
	omci_aes_cmac(t_psk, msg, len, mac);
}

/**
 * t_challenge - authentication step 1 and 2 as the OLT runs them
 * @olt: filled with the OLT challenge the test writes
 * @onu: filled with the ONU challenge the ONU answers
 *
 * The OLT offers AES-CMAC-128, writes a challenge of two rows and sets the
 * OLT challenge status.
 */
static void t_challenge(uint8_t *olt, uint8_t *onu)
{
	struct mib_inst *inst = t_inst();
	uint8_t caps[OMCI_KEY_LEN] = { 0 };
	uint8_t row[T_ROW];
	unsigned int i;

	caps[OMCI_KEY_LEN - 1] = 0x07;
	CHECK_EQ(t_set(0x100, SECURITY_OLT_CRYPTO, caps), OMCI_RESULT_OK);
	for (i = 0; i < T_CHALLENGE_ROWS; i++) {
		row[0] = i + 1;
		memset(row + 1, 0xa0 + i, OMCI_KEY_LEN);
		memcpy(olt + i * OMCI_KEY_LEN, row + 1, OMCI_KEY_LEN);
		CHECK_EQ(t_set(0x101 + i, SECURITY_OLT_CHALLENGE, row),
			 OMCI_RESULT_OK);
	}
	CHECK_EQ(mib_attr_uint(inst, SECURITY_OLT_CHALLENGE_STATUS), 0);
	CHECK_EQ(t_set_u8(0x110, SECURITY_OLT_CHALLENGE_STATUS, 1),
		 OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_copy(inst, SECURITY_ONU_CHALLENGE, onu,
			       T_CHALLENGE_LEN), T_CHALLENGE_LEN);
}

/**
 * t_olt_result - authentication step 3: the OLT writes its result
 * @olt: the OLT challenge
 * @onu: the ONU challenge
 * @good: write the right result; else one byte differs
 */
static void t_olt_result(const uint8_t *olt, const uint8_t *onu, bool good)
{
	static const uint8_t crypto = SECURITY_CRYPTO_AES_CMAC_128;
	const uint8_t *parts[] = { &crypto, onu, olt,
				   (const uint8_t *)T_SERIAL, NULL };
	const size_t lens[] = { 1, T_CHALLENGE_LEN, T_CHALLENGE_LEN, 8 };
	uint8_t row[T_ROW];

	row[0] = 1;
	t_cmac(row + 1, parts, lens);
	if (!good)
		row[1] ^= 0x01;
	CHECK_EQ(t_set(0x120, SECURITY_OLT_RESULT, row), OMCI_RESULT_OK);
	CHECK_EQ(mib_attr_uint(t_inst(), SECURITY_OLT_RESULT_STATUS), 0);
}

/**
 * test_cmac - AES-CMAC against the four examples of RFC 4493
 */
static void test_cmac(void)
{
	static const uint8_t key[OMCI_KEY_LEN] = {
		0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
		0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
	};
	static const uint8_t msg[64] = {
		0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
		0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
		0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
		0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
		0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
		0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
		0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
		0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
	};
	static const uint8_t mac0[OMCI_KEY_LEN] = {
		0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
		0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46,
	};
	static const uint8_t mac16[OMCI_KEY_LEN] = {
		0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
		0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c,
	};
	static const uint8_t mac40[OMCI_KEY_LEN] = {
		0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30,
		0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27,
	};
	static const uint8_t mac64[OMCI_KEY_LEN] = {
		0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92,
		0xfc, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3c, 0xfe,
	};
	uint8_t mac[OMCI_KEY_LEN];

	omci_aes_cmac(key, msg, 0, mac);
	CHECK_MEM(mac, mac0, OMCI_KEY_LEN);
	omci_aes_cmac(key, msg, 16, mac);
	CHECK_MEM(mac, mac16, OMCI_KEY_LEN);
	omci_aes_cmac(key, msg, 40, mac);
	CHECK_MEM(mac, mac40, OMCI_KEY_LEN);
	omci_aes_cmac(key, msg, 64, mac);
	CHECK_MEM(mac, mac64, OMCI_KEY_LEN);
}

/**
 * test_auth_success - the three steps, then the key and the status
 *
 * Step 2 answers with a challenge of as many rows as the OLT's and the ONU
 * result of ITU-T G.988 clause 9.13.11. It reports both tables. Step 3
 * hands the master session key over only after the response to the Set,
 * then reports success with the name of the key.
 */
static void test_auth_success(void)
{
	static const uint8_t crypto = SECURITY_CRYPTO_AES_CMAC_128;
	static const uint8_t zero[8];
	uint8_t olt[T_CHALLENGE_LEN], onu[T_CHALLENGE_LEN];
	uint8_t expected[OMCI_KEY_LEN], result[OMCI_KEY_LEN];
	struct mib_inst *inst;

	t_setup();
	inst = t_inst();
	CHECK(inst != NULL);
	if (!inst)
		return;
	t_challenge(olt, onu);
	CHECK_EQ(mib_attr_uint(inst, SECURITY_ONU_CRYPTO),
		 SECURITY_CRYPTO_AES_CMAC_128);
	CHECK_EQ(onu[0], 0);
	CHECK_EQ(onu[T_CHALLENGE_LEN - 1], T_CHALLENGE_LEN - 1);
	{
		const uint8_t *parts[] = { &crypto, olt, onu, zero, NULL };
		const size_t lens[] = { 1, T_CHALLENGE_LEN, T_CHALLENGE_LEN,
					sizeof(zero) };

		t_cmac(expected, parts, lens);
	}
	CHECK_EQ(mib_rows_copy(inst, SECURITY_ONU_RESULT, result,
			       sizeof(result)), OMCI_KEY_LEN);
	CHECK_MEM(result, expected, OMCI_KEY_LEN);
	t_poll();
	CHECK(t_avc_sent(SECURITY_ONU_CHALLENGE, -1));
	CHECK(t_avc_sent(SECURITY_ONU_RESULT, -1));

	t_olt_result(olt, onu, true);
	CHECK_EQ(t_set_u8(0x121, SECURITY_OLT_RESULT_STATUS, 1),
		 OMCI_RESULT_OK);
	CHECK_EQ(t.msk_sets, 0);
	CHECK_EQ(mib_attr_uint(inst, SECURITY_AUTH_STATUS),
		 SECURITY_AUTH_INDETERMINATE);
	t_poll();
	CHECK_EQ(t.msk_sets, 1);
	CHECK_EQ(t.msk_tx, 0);
	{
		const uint8_t *parts[] = { olt, onu, NULL };
		const size_t lens[] = { T_CHALLENGE_LEN, T_CHALLENGE_LEN };

		t_cmac(expected, parts, lens);
	}
	CHECK_MEM(t.msk, expected, OMCI_KEY_LEN);
	{
		const uint8_t *parts[] = { onu, olt, t_msk_constant, NULL };
		const size_t lens[] = { T_CHALLENGE_LEN, T_CHALLENGE_LEN,
					OMCI_KEY_LEN };

		t_cmac(expected, parts, lens);
	}
	CHECK_MEM(mib_attr_ptr(inst, SECURITY_MSK_NAME), expected,
		  OMCI_KEY_LEN);
	CHECK_EQ(mib_attr_uint(inst, SECURITY_AUTH_STATUS),
		 SECURITY_AUTH_SUCCESS);
	CHECK(t_avc_sent(SECURITY_AUTH_STATUS, SECURITY_AUTH_SUCCESS));
	CHECK(!omci.security.commit);
	CHECK(!omci.security.challenge_pending);
	CHECK_EQ(mib_rows_size(inst, SECURITY_OLT_CHALLENGE), 0);
	CHECK_EQ(mib_rows_size(inst, SECURITY_ONU_CHALLENGE), 0);
	CHECK_EQ(mib_rows_size(inst, SECURITY_ONU_RESULT), 0);
	CHECK_EQ(mib_rows_size(inst, SECURITY_OLT_RESULT), 0);

	CHECK_EQ(t_set_u8(0x122, SECURITY_OLT_RESULT_STATUS, 1),
		 OMCI_RESULT_ATTRIBUTES_FAILED);
	t_poll();
	CHECK_EQ(t.msk_sets, 1);
	CHECK(!t_avc_sent(SECURITY_AUTH_STATUS, -1));
	CHECK_EQ(mib_attr_uint(inst, SECURITY_AUTH_STATUS),
		 SECURITY_AUTH_SUCCESS);

	omci_omcc_set(&omci, false);
	CHECK_EQ(mib_attr_uint(inst, SECURITY_AUTH_STATUS),
		 SECURITY_AUTH_INDETERMINATE);
	memset(expected, 0, sizeof(expected));
	CHECK_MEM(mib_attr_ptr(inst, SECURITY_MSK_NAME), expected,
		  OMCI_KEY_LEN);
}

/**
 * test_auth_failure - a wrong OLT result, a refused key, no AES-CMAC
 *
 * Each reports authentication failure and hands no key over; a key the
 * daemon refuses reports failure after the attempt. A daemon that answers
 * -EAGAIN gets the key again at the next poll; the status changes only
 * then.
 */
static void test_auth_failure(void)
{
	uint8_t olt[T_CHALLENGE_LEN], onu[T_CHALLENGE_LEN];
	uint8_t caps[OMCI_KEY_LEN] = { 0 };

	t_setup();
	t_challenge(olt, onu);
	t_olt_result(olt, onu, false);
	CHECK_EQ(t_set_u8(0x121, SECURITY_OLT_RESULT_STATUS, 1),
		 OMCI_RESULT_OK);
	CHECK_EQ(mib_attr_uint(t_inst(), SECURITY_AUTH_STATUS),
		 SECURITY_AUTH_FAILURE);
	t_poll();
	CHECK_EQ(t.msk_sets, 0);
	CHECK(t_avc_sent(SECURITY_AUTH_STATUS, SECURITY_AUTH_FAILURE));

	t_setup();
	t.msk_err = -EAGAIN;
	t_challenge(olt, onu);
	t_olt_result(olt, onu, true);
	CHECK_EQ(t_set_u8(0x121, SECURITY_OLT_RESULT_STATUS, 1),
		 OMCI_RESULT_OK);
	t_poll();
	CHECK_EQ(t.msk_sets, 1);
	CHECK(omci.security.commit);
	CHECK(!t_avc_sent(SECURITY_AUTH_STATUS, -1));
	CHECK_EQ(mib_attr_uint(t_inst(), SECURITY_AUTH_STATUS),
		 SECURITY_AUTH_INDETERMINATE);
	t.msk_err = 0;
	t_poll();
	CHECK_EQ(t.msk_sets, 2);
	CHECK(!omci.security.commit);
	CHECK(t_avc_sent(SECURITY_AUTH_STATUS, SECURITY_AUTH_SUCCESS));

	t_setup();
	t.msk_err = -EOPNOTSUPP;
	t_challenge(olt, onu);
	t_olt_result(olt, onu, true);
	CHECK_EQ(t_set_u8(0x121, SECURITY_OLT_RESULT_STATUS, 1),
		 OMCI_RESULT_OK);
	t_poll();
	CHECK_EQ(t.msk_sets, 1);
	CHECK_EQ(mib_attr_uint(t_inst(), SECURITY_AUTH_STATUS),
		 SECURITY_AUTH_FAILURE);
	CHECK(t_avc_sent(SECURITY_AUTH_STATUS, SECURITY_AUTH_FAILURE));

	t_setup();
	caps[OMCI_KEY_LEN - 1] = 0x06;
	CHECK_EQ(t_set(0x100, SECURITY_OLT_CRYPTO, caps), OMCI_RESULT_OK);
	CHECK_EQ(t_set_u8(0x110, SECURITY_OLT_CHALLENGE_STATUS, 1),
		 OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(t_inst(), SECURITY_ONU_RESULT), 0);
	CHECK_EQ(mib_attr_uint(t_inst(), SECURITY_AUTH_STATUS),
		 SECURITY_AUTH_FAILURE);
}

/**
 * test_auth_no_psk - without a pre-shared key every authentication fails
 *
 * There is no default key: step 2 reports failure and draws no challenge.
 * The missing key is logged once.
 */
static void test_auth_no_psk(void)
{
	uint8_t caps[OMCI_KEY_LEN] = { 0 };
	uint8_t row[T_ROW];
	unsigned int warnings;

	t_setup();
	omci_free(&omci);
	CHECK_EQ(omci_init(&omci, &t_ops, &t), 0);
	CHECK_EQ(omci_hooks_register(&omci, &omci_security_ops), 0);
	omci_omcc_set(&omci, true);
	CHECK(!omci.security.psk_set);
	warnings = fake_backend.logs[LOG_WARNING];

	caps[OMCI_KEY_LEN - 1] = 0x01;
	row[0] = 1;
	memset(row + 1, 0xa0, OMCI_KEY_LEN);
	CHECK_EQ(t_set(0x100, SECURITY_OLT_CRYPTO, caps), OMCI_RESULT_OK);
	CHECK_EQ(t_set(0x101, SECURITY_OLT_CHALLENGE, row), OMCI_RESULT_OK);
	CHECK_EQ(t_set_u8(0x110, SECURITY_OLT_CHALLENGE_STATUS, 1),
		 OMCI_RESULT_OK);
	CHECK_EQ(mib_rows_size(t_inst(), SECURITY_ONU_RESULT), 0);
	CHECK_EQ(mib_attr_uint(t_inst(), SECURITY_AUTH_STATUS),
		 SECURITY_AUTH_FAILURE);
	CHECK_EQ(t.random_next, 0);
	t_poll();
	CHECK(t_avc_sent(SECURITY_AUTH_STATUS, SECURITY_AUTH_FAILURE));
	CHECK_EQ(t_set_u8(0x111, SECURITY_OLT_CHALLENGE_STATUS, 1),
		 OMCI_RESULT_OK);
	CHECK_EQ(fake_backend.logs[LOG_WARNING], warnings + 1);
}

static void test_auth_session(void)
{
	uint8_t olt[T_CHALLENGE_LEN], onu[T_CHALLENGE_LEN];
	struct mib_inst *inst;

	t_setup();
	inst = t_inst();
	t_challenge(olt, onu);
	t_olt_result(olt, onu, true);
	CHECK(omci.security.challenge_pending);
	omci_omcc_set(&omci, false);
	CHECK(!omci.security.challenge_pending);
	CHECK_EQ(mib_rows_size(inst, SECURITY_OLT_CHALLENGE), 0);
	CHECK_EQ(mib_rows_size(inst, SECURITY_ONU_CHALLENGE), 0);
	CHECK_EQ(mib_rows_size(inst, SECURITY_ONU_RESULT), 0);
	CHECK_EQ(mib_rows_size(inst, SECURITY_OLT_RESULT), 0);
	CHECK_EQ(mib_attr_uint(inst, SECURITY_OLT_CHALLENGE_STATUS), 0);

	omci_omcc_set(&omci, true);
	CHECK_EQ(t_set_u8(0x121, SECURITY_OLT_RESULT_STATUS, 1),
		 OMCI_RESULT_ATTRIBUTES_FAILED);
	t_poll();
	CHECK_EQ(t.msk_sets, 0);
	CHECK(!t_avc_sent(SECURITY_AUTH_STATUS, -1));
	CHECK_EQ(mib_attr_uint(inst, SECURITY_AUTH_STATUS),
		 SECURITY_AUTH_INDETERMINATE);
}

/**
 * test_auth_reset - a MIB reset before the poll drops the key
 */
static void test_auth_reset(void)
{
	uint8_t olt[T_CHALLENGE_LEN], onu[T_CHALLENGE_LEN];

	t_setup();
	t_challenge(olt, onu);
	t_olt_result(olt, onu, true);
	CHECK_EQ(t_set_u8(0x121, SECURITY_OLT_RESULT_STATUS, 1),
		 OMCI_RESULT_OK);
	omci_mib_reset(&omci);
	t_poll();
	CHECK_EQ(t.msk_sets, 0);
	CHECK_EQ(mib_attr_uint(t_inst(), SECURITY_AUTH_STATUS),
		 SECURITY_AUTH_INDETERMINATE);
}

/**
 * t_bcast_set - write one row of the broadcast key table
 * @tci: the transaction id
 * @control: the row control byte
 * @id: the row identifier byte
 * @fill: the byte of the key fragment
 *
 * Return: the result of the Set.
 */
static uint8_t t_bcast_set(uint16_t tci, uint8_t control, uint8_t id,
			   uint8_t fill)
{
	uint8_t row[T_BCAST_ROW];

	row[0] = control;
	row[1] = id;
	memset(row + 2, fill, OMCI_KEY_LEN);
	return t_set(tci, SECURITY_BCAST_KEYS, row);
}

static void test_auth_kept(void)
{
	uint8_t olt[T_CHALLENGE_LEN], onu[T_CHALLENGE_LEN];
	uint8_t name[OMCI_KEY_LEN], zero[OMCI_KEY_LEN] = { 0 };

	t_setup();
	t_challenge(olt, onu);
	t_olt_result(olt, onu, true);
	CHECK_EQ(t_set_u8(0x121, SECURITY_OLT_RESULT_STATUS, 1),
		 OMCI_RESULT_OK);
	t_poll();
	CHECK_EQ(mib_attr_uint(t_inst(), SECURITY_AUTH_STATUS),
		 SECURITY_AUTH_SUCCESS);
	memcpy(name, mib_attr_ptr(t_inst(), SECURITY_MSK_NAME), sizeof(name));
	CHECK(memcmp(name, zero, sizeof(name)));
	CHECK_EQ(t_bcast_set(0x200, 0x00, 0x40, 0x11), OMCI_RESULT_OK);
	CHECK_EQ(t_bcast_set(0x201, 0x00, 0x80, 0x22), OMCI_RESULT_OK);
	CHECK(t.bcast_held[1] && t.bcast_held[2]);

	omci_mib_reset(&omci);
	CHECK_EQ(mib_attr_uint(t_inst(), SECURITY_AUTH_STATUS),
		 SECURITY_AUTH_SUCCESS);
	CHECK_MEM(mib_attr_ptr(t_inst(), SECURITY_MSK_NAME), name,
		  sizeof(name));
	CHECK(!t.bcast_held[1] && !t.bcast_held[2]);
	CHECK_EQ(t.msk_sets, 1);

	omci_omcc_set(&omci, false);
	omci_mib_reset(&omci);
	CHECK_EQ(mib_attr_uint(t_inst(), SECURITY_AUTH_STATUS),
		 SECURITY_AUTH_INDETERMINATE);
	CHECK_MEM(mib_attr_ptr(t_inst(), SECURITY_MSK_NAME), zero,
		  sizeof(zero));
}

/**
 * test_bcast_keys - the broadcast key table reaches the PON MAC
 *
 * Each row acts on its own key index only: a set row hands over the
 * fragment 0 of 16 bytes, a cleared row clears its index, a cleared table
 * clears both. A fragment without its fragment 0 is stored and not handed
 * over; fragments that hold more than 16 bytes are refused. A key the
 * daemon refuses fails the Set and is not stored.
 */
static void test_bcast_keys(void)
{
	uint8_t key[OMCI_KEY_LEN];
	size_t rows;

	t_setup();
	CHECK_EQ(t_bcast_set(0x200, 0x00, 0x40, 0x11), OMCI_RESULT_OK);
	CHECK_EQ(t.bcast_calls, 1);
	CHECK(t.bcast_held[1]);
	memset(key, 0x11, sizeof(key));
	CHECK_MEM(t.bcast[1], key, OMCI_KEY_LEN);

	CHECK_EQ(t_bcast_set(0x201, 0x00, 0x81, 0x22), OMCI_RESULT_OK);
	CHECK_EQ(t_bcast_set(0x202, 0x40, 0x80, 0x22),
		 OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(t.bcast_calls, 1);
	CHECK_EQ(t_bcast_set(0x203, 0x00, 0x80, 0x22), OMCI_RESULT_OK);
	CHECK_EQ(t.bcast_calls, 2);
	CHECK_EQ(t.bcast_last, 2);
	CHECK(t.bcast_held[2]);

	CHECK_EQ(t_bcast_set(0x204, 0x00, 0x40, 0x33), OMCI_RESULT_OK);
	CHECK_EQ(t.bcast_calls, 3);
	CHECK_EQ(t.bcast_last, 1);
	CHECK(t.bcast_held[2]);

	CHECK_EQ(t_bcast_set(0x205, 0x01, 0x40, 0), OMCI_RESULT_OK);
	CHECK(!t.bcast_held[1]);
	CHECK(t.bcast_held[2]);

	rows = mib_rows_size(t_inst(), SECURITY_BCAST_KEYS);
	t.bcast_err = -EOPNOTSUPP;
	CHECK_EQ(t_bcast_set(0x206, 0x00, 0x40, 0x44),
		 OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(mib_rows_size(t_inst(), SECURITY_BCAST_KEYS), rows);
	t.bcast_err = 0;

	CHECK_EQ(t_bcast_set(0x207, 0x02, 0, 0), OMCI_RESULT_OK);
	CHECK(!t.bcast_held[1]);
	CHECK(!t.bcast_held[2]);
	CHECK_EQ(mib_rows_size(t_inst(), SECURITY_BCAST_KEYS), 0);
}

static void test_bcast_index(void)
{
	t_setup();
	CHECK_EQ(t_bcast_set(0x215, 0x00, 0x00, 0x66),
		 OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(t_bcast_set(0x216, 0x00, 0xc0, 0x66),
		 OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(mib_rows_size(t_inst(), SECURITY_BCAST_KEYS), 0);
	CHECK_EQ(t_bcast_set(0x217, 0x01, 0xc0, 0), OMCI_RESULT_OK);
	CHECK_EQ(t.bcast_calls, 0);
}

static void test_bcast_fragments(void)
{
	uint8_t key[OMCI_KEY_LEN];

	t_setup();
	CHECK_EQ(t_bcast_set(0x210, 0x80, 0x40, 0x11), OMCI_RESULT_OK);
	CHECK_EQ(t.bcast_calls, 0);
	CHECK_EQ(t_bcast_set(0x211, 0x80, 0x41, 0x22), OMCI_RESULT_OK);
	CHECK_EQ(t.bcast_calls, 1);
	CHECK_EQ(t.bcast_last, 1);
	memset(key, 0x11, 8);
	memset(key + 8, 0x22, 8);
	CHECK_MEM(t.bcast[1], key, OMCI_KEY_LEN);
	CHECK_EQ(t_bcast_set(0x212, 0x80, 0x42, 0x33),
		 OMCI_RESULT_ATTRIBUTES_FAILED);
	CHECK_EQ(t.bcast_calls, 1);

	CHECK_EQ(t_bcast_set(0x213, 0xc0, 0x81, 0x55), OMCI_RESULT_OK);
	CHECK_EQ(t.bcast_calls, 1);
	CHECK_EQ(t_bcast_set(0x214, 0x40, 0x80, 0x44), OMCI_RESULT_OK);
	CHECK_EQ(t.bcast_calls, 2);
	CHECK_EQ(t.bcast_last, 2);
	memset(key, 0x44, 4);
	memset(key + 4, 0x55, 12);
	CHECK_MEM(t.bcast[2], key, OMCI_KEY_LEN);
	CHECK_EQ(mib_rows_size(t_inst(), SECURITY_BCAST_KEYS),
		 4 * T_BCAST_ROW);
}

/**
 * main - run every case
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	test_cmac();
	test_auth_success();
	test_auth_failure();
	test_auth_no_psk();
	test_auth_session();
	test_auth_reset();
	test_auth_kept();
	test_bcast_keys();
	test_bcast_index();
	test_bcast_fragments();
	omci_free(&omci);
	return test_report("test-security");
}
