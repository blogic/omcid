// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <string.h>

#include "log.h"
#include "omci.h"

#define AES_BLOCK		16
#define AES_ROUNDS		10
#define AES_ROUND_KEYS		((AES_ROUNDS + 1) * AES_BLOCK)
#define CMAC_RB			0x87

#define CHALLENGE_ROW		17
#define CHALLENGE_ROWS_MAX	16
#define CHALLENGE_MAX		(CHALLENGE_ROWS_MAX * OMCI_KEY_LEN)
#define SERIAL_LEN		8
#define ONU_G_SERIAL		3
#define RESULT_PAD		8
#define HASH_INPUT_MAX		(1 + 2 * CHALLENGE_MAX + RESULT_PAD)

#define BCAST_ROW_CONTROL	0
#define BCAST_ROW_ID		1
#define BCAST_ROW_FRAGMENT	2
#define BCAST_ROW_OP		0x03
#define BCAST_OP_SET		0x00
#define BCAST_OP_CLEAR_ROW	0x01
#define BCAST_OP_CLEAR_TABLE	0x02
#define BCAST_FRAGMENT_LEN	0xf0
#define BCAST_FRAGMENT_LEN_SHIFT	4
#define BCAST_INDEX_SHIFT	6
#define BCAST_FRAGMENT_NUMBER	0x0f
#define BCAST_ROW_ID_MASK	0xcf

static const uint8_t aes_sbox[256] = {
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
	0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
	0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
	0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
	0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
	0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
	0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
	0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
	0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
	0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
	0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
	0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
	0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
	0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
	0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
	0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
	0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
	0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
	0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
	0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
	0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
	0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
	0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
	0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
	0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

static const uint8_t aes_rcon[AES_ROUNDS] = {
	0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
};

static const uint8_t msk_name_constant[OMCI_KEY_LEN] = {
	0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93,
	0x31, 0x41, 0x59, 0x26, 0x53, 0x58, 0x97, 0x93,
};

/**
 * aes_key_expand - the round keys of an AES-128 key
 * @key: the 16 key bytes
 * @round_keys: AES_ROUND_KEYS bytes, written
 *
 * FIPS-197 clause 5.2.
 */
static void aes_key_expand(const uint8_t *key, uint8_t *round_keys)
{
	unsigned int i;

	memcpy(round_keys, key, AES_BLOCK);
	for (i = AES_BLOCK; i < AES_ROUND_KEYS; i += 4) {
		uint8_t word[4];

		memcpy(word, round_keys + i - 4, 4);
		if (!(i % AES_BLOCK)) {
			uint8_t first = word[0];
			uint8_t rcon = aes_rcon[i / AES_BLOCK - 1];

			word[0] = aes_sbox[word[1]] ^ rcon;
			word[1] = aes_sbox[word[2]];
			word[2] = aes_sbox[word[3]];
			word[3] = aes_sbox[first];
		}
		round_keys[i] = round_keys[i - AES_BLOCK] ^ word[0];
		round_keys[i + 1] = round_keys[i + 1 - AES_BLOCK] ^ word[1];
		round_keys[i + 2] = round_keys[i + 2 - AES_BLOCK] ^ word[2];
		round_keys[i + 3] = round_keys[i + 3 - AES_BLOCK] ^ word[3];
	}
}

/**
 * aes_xtime - multiply by x in GF(2^8)
 * @value: the byte
 *
 * Return: the product modulo x^8 + x^4 + x^3 + x + 1.
 */
static uint8_t aes_xtime(uint8_t value)
{
	return (uint8_t)(value << 1) ^ ((value & 0x80) ? 0x1b : 0);
}

/**
 * aes_round - one round of the AES cipher on the state
 * @state: the 16 bytes, column by column
 * @round_key: the 16 bytes of the round key
 * @mix: run MixColumns; the last round does not
 *
 * SubBytes, ShiftRows, MixColumns and AddRoundKey of FIPS-197 clause 5.1.
 */
static void aes_round(uint8_t *state, const uint8_t *round_key, bool mix)
{
	uint8_t shifted[AES_BLOCK];
	unsigned int row, col;

	for (col = 0; col < 4; col++) {
		for (row = 0; row < 4; row++)
			shifted[row + 4 * col] =
				aes_sbox[state[row + 4 * ((col + row) % 4)]];
	}
	for (col = 0; mix && col < 4; col++) {
		uint8_t *column = shifted + 4 * col;
		uint8_t all = column[0] ^ column[1] ^ column[2] ^ column[3];
		uint8_t first = column[0];

		column[0] ^= all ^ aes_xtime(column[0] ^ column[1]);
		column[1] ^= all ^ aes_xtime(column[1] ^ column[2]);
		column[2] ^= all ^ aes_xtime(column[2] ^ column[3]);
		column[3] ^= all ^ aes_xtime(column[3] ^ first);
	}
	for (col = 0; col < AES_BLOCK; col++)
		state[col] = shifted[col] ^ round_key[col];
}

/**
 * aes_encrypt - encrypt one block with AES-128
 * @round_keys: the round keys of aes_key_expand()
 * @in: the 16 bytes of plain text
 * @out: the 16 bytes of cipher text; may be @in
 */
static void aes_encrypt(const uint8_t *round_keys, const uint8_t *in,
			uint8_t *out)
{
	uint8_t state[AES_BLOCK];
	unsigned int i;

	for (i = 0; i < AES_BLOCK; i++)
		state[i] = in[i] ^ round_keys[i];
	for (i = 1; i <= AES_ROUNDS; i++)
		aes_round(state, round_keys + i * AES_BLOCK, i < AES_ROUNDS);
	memcpy(out, state, AES_BLOCK);
}

/**
 * cmac_subkey - double a block in GF(2^128)
 * @in: the block
 * @out: the block shifted left by one bit, with the constant Rb added when
 *       the bit shifted out was set
 *
 * NIST SP800-38B clause 6.1.
 */
static void cmac_subkey(const uint8_t *in, uint8_t *out)
{
	uint8_t carry = in[0] & 0x80;
	unsigned int i;

	for (i = 0; i < AES_BLOCK - 1; i++)
		out[i] = (uint8_t)(in[i] << 1) | (in[i + 1] >> 7);
	out[AES_BLOCK - 1] = (uint8_t)(in[AES_BLOCK - 1] << 1);
	if (carry)
		out[AES_BLOCK - 1] ^= CMAC_RB;
}

/**
 * omci_aes_cmac - the AES-CMAC of a message, 128 bits
 * @key: the 16 key bytes
 * @msg: the message
 * @len: its length; 0 is allowed
 * @mac: the 16 bytes of the result
 *
 * NIST SP800-38B with AES-128, the function ITU-T G.9807.1 clause C.15.3.1
 * names AES-CMAC(K, M, 128) and ITU-T G.988 clause 9.13.11 names
 * AES-CMAC-128.
 */
void omci_aes_cmac(const uint8_t *key, const uint8_t *msg, size_t len,
		   uint8_t *mac)
{
	uint8_t round_keys[AES_ROUND_KEYS];
	uint8_t subkey[AES_BLOCK], last[AES_BLOCK], x[AES_BLOCK] = { 0 };
	size_t blocks = len ? (len + AES_BLOCK - 1) / AES_BLOCK : 1;
	size_t tail = len - (blocks - 1) * AES_BLOCK;
	size_t i, j;

	aes_key_expand(key, round_keys);
	aes_encrypt(round_keys, x, subkey);
	cmac_subkey(subkey, subkey);
	if (tail != AES_BLOCK)
		cmac_subkey(subkey, subkey);

	memset(last, 0, sizeof(last));
	memcpy(last, msg + (blocks - 1) * AES_BLOCK, tail);
	if (tail != AES_BLOCK)
		last[tail] = 0x80;

	for (i = 0; i + 1 < blocks; i++) {
		for (j = 0; j < AES_BLOCK; j++)
			x[j] ^= msg[i * AES_BLOCK + j];
		aes_encrypt(round_keys, x, x);
	}
	for (j = 0; j < AES_BLOCK; j++)
		x[j] ^= last[j] ^ subkey[j];
	aes_encrypt(round_keys, x, mac);

	explicit_bzero(round_keys, sizeof(round_keys));
	explicit_bzero(subkey, sizeof(subkey));
	explicit_bzero(last, sizeof(last));
	explicit_bzero(x, sizeof(x));
}

/**
 * omci_security_psk_set - set the pre-shared key of the authentication
 * @omci: the core
 * @psk: the 16 key bytes
 */
void omci_security_psk_set(struct omci *omci, const uint8_t *psk)
{
	memcpy(omci->security.psk, psk, OMCI_KEY_LEN);
	omci->security.psk_set = true;
}

/**
 * security_init - start the authentication state without a key
 * @omci: the core
 *
 * There is no default pre-shared key: ITU-T G.988 clause 9.13.11 stores a
 * key of the ONU's own at the ONU and the operator (user, 2026-10-01).
 * Until a daemon sets one with omci_security_psk_set(), every
 * authentication ends in failure.
 */
void security_init(struct omci *omci)
{
	memset(&omci->security, 0, sizeof(omci->security));
}

/**
 * psk_present - whether the authentication has a pre-shared key
 * @omci: the core
 *
 * The first authentication without one logs it.
 *
 * Return: true when a key was set.
 */
static bool psk_present(struct omci *omci)
{
	struct omci_security *sec = &omci->security;

	if (sec->psk_set)
		return true;
	if (!sec->psk_logged)
		LOG_W("authentication: no pre-shared key (option psk_hex)");
	sec->psk_logged = true;
	return false;
}

/**
 * security_inst - the enhanced security control instance
 * @omci: the core
 *
 * Return: ME 332 instance 0, or NULL when the MIB has none.
 */
static struct mib_inst *security_inst(struct omci *omci)
{
	return mib_inst_find(&omci->mib, ME_CLASS_ENHANCED_SECURITY, 0);
}

/**
 * numbered_rows_collect - concatenate a table whose rows start with a number
 * @inst: the instance
 * @attr_num: the table, with rows of a row number from 1 and 16 bytes
 * @buf: the contents of the rows in row number order
 * @max: the room in @buf
 *
 * Return: the bytes written, or 0 for an empty table, a gap in the row
 * numbers or a table larger than @max.
 */
static size_t numbered_rows_collect(struct mib_inst *inst,
				    unsigned int attr_num, uint8_t *buf,
				    size_t max)
{
	size_t rows = mib_rows_size(inst, attr_num) / CHALLENGE_ROW;
	size_t number, len = 0;

	if (rows * OMCI_KEY_LEN > max)
		return 0;
	for (number = 1; number <= rows; number++) {
		struct mib_row *row;
		bool found = false;

		list_for_each_entry(row, &inst->rows[attr_num - 1], list) {
			if (row->len != CHALLENGE_ROW || row->data[0] != number)
				continue;
			memcpy(buf + len, row->data + 1, OMCI_KEY_LEN);
			found = true;
			break;
		}
		if (!found)
			return 0;
		len += OMCI_KEY_LEN;
	}
	return len;
}

/**
 * crypto_offered - whether the OLT offers AES-CMAC-128
 * @inst: the enhanced security control instance
 *
 * Bit position 1 is the least significant bit of the 16 bytes of the OLT
 * crypto capabilities (ITU-T G.988 clause 9.13.11).
 *
 * Return: true when the bit is set.
 */
static bool crypto_offered(struct mib_inst *inst)
{
	const uint8_t *caps = mib_attr_ptr(inst, SECURITY_OLT_CRYPTO);

	return caps && (caps[OMCI_KEY_LEN - 1] & 0x01);
}

/**
 * hash_input - lay out the message of one authentication hash
 * @buf: HASH_INPUT_MAX bytes
 * @first: the first challenge
 * @first_len: its length
 * @second: the second challenge
 * @second_len: its length
 * @tail: the last part, or NULL
 * @tail_len: its length
 * @crypto: start with the selected crypto capability byte
 *
 * Return: the length of the message.
 */
static size_t hash_input(uint8_t *buf, const uint8_t *first, size_t first_len,
			 const uint8_t *second, size_t second_len,
			 const uint8_t *tail, size_t tail_len, bool crypto)
{
	size_t len = 0;

	if (crypto)
		buf[len++] = SECURITY_CRYPTO_AES_CMAC_128;
	memcpy(buf + len, first, first_len);
	len += first_len;
	memcpy(buf + len, second, second_len);
	len += second_len;
	if (tail)
		memcpy(buf + len, tail, tail_len);
	return len + (tail ? tail_len : 0);
}

/**
 * status_report - set the ONU authentication status and report it
 * @omci: the core
 * @inst: the enhanced security control instance
 * @status: enum security_auth_status
 *
 * The attribute value change goes out also when the value stays: the OLT
 * waits for it to learn which OMCI integrity key the ONU uses (ITU-T
 * G.9807.1 clause C.15.8.2).
 */
static void status_report(struct omci *omci, struct mib_inst *inst,
			  enum security_auth_status status)
{
	omci->security.auth_status = status;
	mib_attr_uint_set(inst, SECURITY_AUTH_STATUS, status);
	omci_avc(omci, inst, SECURITY_AUTH_STATUS);
}

/**
 * challenge_answer - authentication step 2: the ONU challenge and result
 * @omci: the core
 * @inst: the enhanced security control instance
 *
 * The ONU selects AES-CMAC-128, draws its challenge (as many rows as the
 * OLT challenge, as the vendor stack does) and computes
 *
 *	ONU_result = AES-CMAC(PSK, selected | OLT_challenge | ONU_challenge |
 *			      0x0000000000000000)
 *
 * of ITU-T G.988 clause 9.13.11. Both tables are written in one go and
 * reported. A step that cannot run, also for want of a pre-shared key,
 * reports authentication failure.
 */
static void challenge_answer(struct omci *omci, struct mib_inst *inst)
{
	static const uint8_t zero[RESULT_PAD];
	uint8_t olt[CHALLENGE_MAX], onu[CHALLENGE_MAX];
	uint8_t input[HASH_INPUT_MAX], result[OMCI_KEY_LEN];
	size_t len, i;

	mib_rows_clear(inst, SECURITY_ONU_CHALLENGE);
	mib_rows_clear(inst, SECURITY_ONU_RESULT);
	if (!psk_present(omci)) {
		status_report(omci, inst, SECURITY_AUTH_FAILURE);
		return;
	}
	len = numbered_rows_collect(inst, SECURITY_OLT_CHALLENGE, olt,
				    sizeof(olt));
	if (!len || !crypto_offered(inst) || !omci->ops->random ||
	    omci->ops->random(omci, onu, len)) {
		LOG_W("authentication: the OLT challenge cannot be answered");
		status_report(omci, inst, SECURITY_AUTH_FAILURE);
		return;
	}

	mib_attr_uint_set(inst, SECURITY_ONU_CRYPTO,
			  SECURITY_CRYPTO_AES_CMAC_128);
	omci_aes_cmac(omci->security.psk, input,
		      hash_input(input, olt, len, onu, len, zero, sizeof(zero),
				 true),
		      result);
	for (i = 0; i < len; i += OMCI_KEY_LEN)
		mib_row_add(inst, SECURITY_ONU_CHALLENGE, onu + i,
			    OMCI_KEY_LEN);
	mib_row_add(inst, SECURITY_ONU_RESULT, result, OMCI_KEY_LEN);
	omci_avc(omci, inst, SECURITY_ONU_CHALLENGE);
	omci_avc(omci, inst, SECURITY_ONU_RESULT);
	explicit_bzero(input, sizeof(input));
}

/**
 * result_check - authentication step 3: check the OLT result
 * @omci: the core
 * @inst: the enhanced security control instance
 *
 * The OLT result must be
 *
 *	OLT_result = AES-CMAC(PSK, selected | ONU_challenge | OLT_challenge |
 *			      ONU serial number)
 *
 * with the serial number of ONU-G attribute 3. When it is, the master
 * session key and its name are
 *
 *	MSK = AES-CMAC(PSK, OLT_challenge | ONU_challenge)
 *	MSK name = AES-CMAC(PSK, ONU_challenge | OLT_challenge |
 *			    0x31415926535897933141592653589793)
 *
 * (ITU-T G.988 clause 9.13.11). They wait for security_poll(), so that the
 * response to the Set goes out under the old OMCI integrity key and the
 * status change under the new one (ITU-T G.9807.1 clause C.15.8.2). A
 * result that does not match reports failure at once, under the old key.
 */
static void result_check(struct omci *omci, struct mib_inst *inst)
{
	struct mib_inst *onu_g = mib_inst_find(&omci->mib, ME_CLASS_ONU_G, 0);
	uint8_t olt[CHALLENGE_MAX], onu[CHALLENGE_MAX];
	uint8_t input[HASH_INPUT_MAX], expected[OMCI_KEY_LEN];
	uint8_t given[OMCI_KEY_LEN];
	uint8_t diff = 0;
	size_t len, i;

	omci->security.commit = false;
	len = numbered_rows_collect(inst, SECURITY_OLT_CHALLENGE, olt,
				    sizeof(olt));
	if (!len || !onu_g ||
	    mib_rows_copy(inst, SECURITY_ONU_CHALLENGE, onu, sizeof(onu)) !=
	    len ||
	    numbered_rows_collect(inst, SECURITY_OLT_RESULT, given,
				  sizeof(given)) != OMCI_KEY_LEN) {
		LOG_W("authentication: no exchange to check the OLT result of");
		status_report(omci, inst, SECURITY_AUTH_FAILURE);
		return;
	}

	omci_aes_cmac(omci->security.psk, input,
		      hash_input(input, onu, len, olt, len,
				 mib_attr_ptr(onu_g, ONU_G_SERIAL), SERIAL_LEN,
				 true),
		      expected);
	for (i = 0; i < OMCI_KEY_LEN; i++)
		diff |= expected[i] ^ given[i];
	if (diff) {
		explicit_bzero(input, sizeof(input));
		LOG_W("authentication: the OLT result does not match");
		status_report(omci, inst, SECURITY_AUTH_FAILURE);
		return;
	}

	omci_aes_cmac(omci->security.psk, input,
		      hash_input(input, olt, len, onu, len, NULL, 0, false),
		      omci->security.msk);
	omci_aes_cmac(omci->security.psk, input,
		      hash_input(input, onu, len, olt, len, msk_name_constant,
				 sizeof(msk_name_constant), false),
		      omci->security.msk_name);
	omci->security.commit = true;
	explicit_bzero(input, sizeof(input));
}

static void exchange_end(struct omci *omci, struct mib_inst *inst)
{
	omci->security.challenge_pending = false;
	mib_rows_clear(inst, SECURITY_OLT_CHALLENGE);
	mib_rows_clear(inst, SECURITY_ONU_CHALLENGE);
	mib_rows_clear(inst, SECURITY_ONU_RESULT);
	mib_rows_clear(inst, SECURITY_OLT_RESULT);
}

/**
 * bcast_index - the key index a broadcast key row names
 * @row: the row, 18 bytes
 *
 * Return: the key index of the two MSBs of the row identifier.
 */
static unsigned int bcast_index(const uint8_t *row)
{
	return row[BCAST_ROW_ID] >> BCAST_INDEX_SHIFT;
}

/**
 * bcast_index_served - whether a key index appears in multicast GEM frames
 * @index: the key index
 *
 * Return: true for 1 and 2; 0 means cleartext and 3 is reserved.
 */
static bool bcast_index_served(unsigned int index)
{
	return index >= SECURITY_BCAST_INDEX_FIRST &&
	       index <= SECURITY_BCAST_INDEX_LAST;
}

/**
 * bcast_key_hand - hand one key index to the PON MAC or clear it
 * @omci: the core
 * @index: the key index, 1 or 2
 * @key: the 16 bytes encrypted with the KEK, or NULL to clear the index
 *
 * Return: OMCI_RESULT_OK, or OMCI_RESULT_PROCESSING_ERROR when the daemon
 * has no callback or refused the key.
 */
static int bcast_key_hand(struct omci *omci, unsigned int index,
			  const uint8_t *key)
{
	if (!omci->ops->bcast_key_set ||
	    omci->ops->bcast_key_set(omci, index, key))
		return OMCI_RESULT_PROCESSING_ERROR;
	return OMCI_RESULT_OK;
}

static size_t fragment_len(const uint8_t *row)
{
	size_t len = (row[BCAST_ROW_CONTROL] & BCAST_FRAGMENT_LEN) >>
		     BCAST_FRAGMENT_LEN_SHIFT;

	return len ? len : OMCI_KEY_LEN;
}

static const uint8_t *fragment_find(struct mib_inst *inst,
				    const uint8_t *written, uint8_t id)
{
	struct mib_row *row;

	if ((written[BCAST_ROW_ID] & BCAST_ROW_ID_MASK) == id)
		return written;
	list_for_each_entry(row, &inst->rows[SECURITY_BCAST_KEYS - 1], list) {
		if (row->len > BCAST_ROW_FRAGMENT &&
		    (row->data[BCAST_ROW_ID] & BCAST_ROW_ID_MASK) == id)
			return row->data;
	}
	return NULL;
}

static int key_join(struct mib_inst *inst, const uint8_t *written,
		    uint8_t *key)
{
	uint8_t first = bcast_index(written) << BCAST_INDEX_SHIFT;
	unsigned int number;
	size_t len = 0;

	for (number = 0; len < OMCI_KEY_LEN; number++) {
		const uint8_t *row = NULL;
		size_t part;

		if (number <= BCAST_FRAGMENT_NUMBER)
			row = fragment_find(inst, written, first | number);
		if (!row)
			return 0;
		part = fragment_len(row);
		if (len + part > OMCI_KEY_LEN)
			return -1;
		memcpy(key + len, row + BCAST_ROW_FRAGMENT, part);
		len += part;
	}
	if ((written[BCAST_ROW_ID] & BCAST_FRAGMENT_NUMBER) >= number)
		return -1;
	return OMCI_KEY_LEN;
}

/**
 * bcast_row_apply - hand the key of one broadcast key table row over
 * @omci: the core
 * @inst: the enhanced security control instance
 * @row: the row as the OLT wrote it, 18 bytes
 *
 * Return: OMCI_RESULT_OK, OMCI_RESULT_PARAMETER_ERROR for the reserved
 * operation, a key index without a key or a key of more than 16 bytes, or
 * OMCI_RESULT_PROCESSING_ERROR for a key the daemon refused.
 */
static int bcast_row_apply(struct omci *omci, struct mib_inst *inst,
			   const uint8_t *row)
{
	unsigned int index = bcast_index(row);
	uint8_t key[OMCI_KEY_LEN];
	int result;

	switch (row[BCAST_ROW_CONTROL] & BCAST_ROW_OP) {
	case BCAST_OP_SET:
		if (!bcast_index_served(index))
			return OMCI_RESULT_PARAMETER_ERROR;
		result = key_join(inst, row, key);
		if (result < 0)
			return OMCI_RESULT_PARAMETER_ERROR;
		if (!result)
			return OMCI_RESULT_OK;
		return bcast_key_hand(omci, index, key);
	case BCAST_OP_CLEAR_ROW:
		if (!bcast_index_served(index))
			return OMCI_RESULT_OK;
		return bcast_key_hand(omci, index, NULL);
	case BCAST_OP_CLEAR_TABLE:
		result = bcast_key_hand(omci, SECURITY_BCAST_INDEX_FIRST, NULL);
		if (result)
			return result;
		return bcast_key_hand(omci, SECURITY_BCAST_INDEX_LAST, NULL);
	default:
		return OMCI_RESULT_PARAMETER_ERROR;
	}
}

/**
 * security_pre_set - check a Set of the enhanced security control
 * @omci: the core
 * @inst: the instance
 * @attr_num: the attribute, or the table attribute of one row
 * @value: the value, or the row
 *
 * A row of the broadcast key table reaches the PON MAC before it is
 * stored (bcast_row_apply()); the other attributes are taken as written.
 *
 * Return: the result of bcast_row_apply(), or OMCI_RESULT_OK.
 */
static int security_pre_set(struct omci *omci, struct mib_inst *inst,
			    unsigned int attr_num, const uint8_t *value)
{
	switch (attr_num) {
	case SECURITY_OLT_RESULT_STATUS:
		if (!value[0] || omci->security.challenge_pending)
			return OMCI_RESULT_OK;
		LOG_W("authentication: an OLT result without an OLT challenge");
		return OMCI_RESULT_PARAMETER_ERROR;
	case SECURITY_BCAST_KEYS:
		return bcast_row_apply(omci, inst, value);
	default:
		return OMCI_RESULT_OK;
	}
}

/**
 * security_post_set - act on a Set of the enhanced security control
 * @omci: the core
 * @inst: the instance
 * @mask: the attributes the Set wrote
 *
 * A Set of the OLT crypto capabilities or of the OLT random challenge table
 * sets the OLT challenge status to false and starts an exchange; a Set of
 * the OLT authentication result table sets the OLT result status to false.
 * A status written true runs its step (ITU-T G.988 clause 9.13.11). The
 * OLT result status ends the exchange. Without an exchange it runs no
 * step: Figure 9.13.11-2 has that transition in state S1 only.
 */
static void security_post_set(struct omci *omci, struct mib_inst *inst,
			      uint16_t mask)
{
	struct omci_security *sec = &omci->security;

	if (mask & (ME_ATTR_MASK(SECURITY_OLT_CRYPTO) |
		    ME_ATTR_MASK(SECURITY_OLT_CHALLENGE)))
		sec->challenge_pending = true;
	if ((mask & (ME_ATTR_MASK(SECURITY_OLT_CRYPTO) |
		     ME_ATTR_MASK(SECURITY_OLT_CHALLENGE))) &&
	    !(mask & ME_ATTR_MASK(SECURITY_OLT_CHALLENGE_STATUS)))
		mib_attr_uint_set(inst, SECURITY_OLT_CHALLENGE_STATUS, 0);
	if ((mask & ME_ATTR_MASK(SECURITY_OLT_RESULT)) &&
	    !(mask & ME_ATTR_MASK(SECURITY_OLT_RESULT_STATUS)))
		mib_attr_uint_set(inst, SECURITY_OLT_RESULT_STATUS, 0);

	if ((mask & ME_ATTR_MASK(SECURITY_OLT_CHALLENGE_STATUS)) &&
	    mib_attr_uint(inst, SECURITY_OLT_CHALLENGE_STATUS))
		challenge_answer(omci, inst);
	if (!(mask & ME_ATTR_MASK(SECURITY_OLT_RESULT_STATUS)) ||
	    !mib_attr_uint(inst, SECURITY_OLT_RESULT_STATUS))
		return;
	result_check(omci, inst);
	exchange_end(omci, inst);
}

/**
 * security_poll - hand an authenticated master session key to the PON MAC
 * @omci: the core
 *
 * Runs before the queued notifications go out, so the attribute value
 * change of the status follows the key. The key is used only while the
 * OLT result status that asked for it still holds; a MIB reset since
 * drops it. A daemon that answers -EAGAIN still holds OMCI messages for
 * the OLT, which must leave under the old OMCI integrity key (ITU-T
 * G.9807.1 clause C.15.8.2 puts only the status change under the new
 * one): the key waits for the next poll or for
 * omci_security_key_commit(). Any other refusal reports failure.
 */
void security_poll(struct omci *omci)
{
	struct omci_security *sec = &omci->security;
	struct mib_inst *inst = security_inst(omci);
	int ret = -1;

	if (!sec->commit)
		return;
	if (!inst || !mib_attr_uint(inst, SECURITY_OLT_RESULT_STATUS))
		goto out;

	if (omci->ops->msk_set)
		ret = omci->ops->msk_set(omci, sec->msk);
	if (ret == -EAGAIN)
		return;
	if (ret) {
		LOG_W("authentication: the master session key was not taken");
		status_report(omci, inst, SECURITY_AUTH_FAILURE);
		goto out;
	}
	memcpy(sec->auth_name, sec->msk_name, sizeof(sec->auth_name));
	mib_attr_set(inst, SECURITY_MSK_NAME, sec->auth_name);
	status_report(omci, inst, SECURITY_AUTH_SUCCESS);
	LOG_N("authentication: the ONU authenticated the OLT");
out:
	sec->commit = false;
	explicit_bzero(sec->msk, sizeof(sec->msk));
	explicit_bzero(sec->msk_name, sizeof(sec->msk_name));
}

/**
 * omci_security_key_waits - whether a master session key waits for the
 *                           PON MAC
 * @omci: the core
 *
 * Return: true from the Set that authenticated the OLT until
 * security_poll() handed the key over or dropped it.
 */
bool omci_security_key_waits(const struct omci *omci)
{
	return omci->security.commit;
}

/**
 * omci_security_key_commit - hand a waiting master session key over now
 * @omci: the core
 */
void omci_security_key_commit(struct omci *omci)
{
	security_poll(omci);
	omci_flush(omci);
}

/**
 * security_session_end - forget the authentication when the OMCC goes down
 * @omci: the core
 *
 * The PON MAC discards the master session key at a deactivation; the ONU
 * authentication status returns to its initial value and the master
 * session key name to all zeros (ITU-T G.988 clause 9.13.11, ITU-T
 * G.9807.1 clause C.15.2.2).
 */
void security_session_end(struct omci *omci)
{
	struct mib_inst *inst = security_inst(omci);
	static const uint8_t zero[OMCI_KEY_LEN];

	omci->security.commit = false;
	omci->security.challenge_pending = false;
	omci->security.auth_status = SECURITY_AUTH_INDETERMINATE;
	explicit_bzero(omci->security.msk, sizeof(omci->security.msk));
	explicit_bzero(omci->security.msk_name,
		       sizeof(omci->security.msk_name));
	explicit_bzero(omci->security.auth_name,
		       sizeof(omci->security.auth_name));
	if (!inst)
		return;
	exchange_end(omci, inst);
	mib_attr_uint_set(inst, SECURITY_OLT_CHALLENGE_STATUS, 0);
	mib_attr_uint_set(inst, SECURITY_OLT_RESULT_STATUS, 0);
	mib_attr_uint_set(inst, SECURITY_AUTH_STATUS,
			  SECURITY_AUTH_INDETERMINATE);
	mib_attr_set(inst, SECURITY_MSK_NAME, zero);
}

/**
 * omci_security_mib_reset - bring the authentication through a MIB reset
 * @omci: the core, whose MIB was seeded again
 */
void omci_security_mib_reset(struct omci *omci)
{
	struct omci_security *sec = &omci->security;
	struct mib_inst *inst = security_inst(omci);

	sec->challenge_pending = false;
	if (!inst)
		return;
	mib_attr_uint_set(inst, SECURITY_AUTH_STATUS, sec->auth_status);
	mib_attr_set(inst, SECURITY_MSK_NAME, sec->auth_name);
	bcast_key_hand(omci, SECURITY_BCAST_INDEX_FIRST, NULL);
	bcast_key_hand(omci, SECURITY_BCAST_INDEX_LAST, NULL);
}

const struct me_ops omci_security_ops = {
	.class_id = ME_CLASS_ENHANCED_SECURITY,
	.pre_set = security_pre_set,
	.post_set = security_post_set,
};
