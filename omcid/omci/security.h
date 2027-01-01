/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: enhanced security control
 *
 * The OMCI authentication of ITU-T G.988 clause 9.13.11 and ITU-T G.9807.1
 * clause C.15.8.2: the three step challenge and response with the
 * pre-shared key; the master session key the daemon hands to the PON MAC;
 * the broadcast key table. The only hash is AES-CMAC-128 (NIST
 * SP800-38B), which the OLT must support.
 */
#ifndef OMCI_SECURITY_H
#define OMCI_SECURITY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hooks.h"

#define OMCI_KEY_LEN			16

#define SECURITY_OLT_CRYPTO		1
#define SECURITY_OLT_CHALLENGE		2
#define SECURITY_OLT_CHALLENGE_STATUS	3
#define SECURITY_ONU_CRYPTO		4
#define SECURITY_ONU_CHALLENGE		5
#define SECURITY_ONU_RESULT		6
#define SECURITY_OLT_RESULT		7
#define SECURITY_OLT_RESULT_STATUS	8
#define SECURITY_AUTH_STATUS		9
#define SECURITY_MSK_NAME		10
#define SECURITY_BCAST_KEYS		11
#define SECURITY_KEY_LENGTH		12

#define SECURITY_CRYPTO_AES_CMAC_128	1
#define SECURITY_KEY_BITS		128
#define SECURITY_BCAST_INDEX_FIRST	1
#define SECURITY_BCAST_INDEX_LAST	2

struct omci;

/**
 * enum security_auth_status - the ONU authentication status, attribute 9
 * @SECURITY_AUTH_INDETERMINATE: not completed since the latest activation
 * @SECURITY_AUTH_SUCCESS: the ONU authenticated the OLT
 * @SECURITY_AUTH_FAILURE: the latest execution failed
 *
 * ITU-T G.988 clause 9.13.11.
 */
enum security_auth_status {
	SECURITY_AUTH_INDETERMINATE = 0,
	SECURITY_AUTH_SUCCESS = 3,
	SECURITY_AUTH_FAILURE = 4,
};

/**
 * struct omci_security - the authentication state of the core
 * @psk: the pre-shared key
 * @psk_set: a daemon set @psk; without it every authentication fails
 * @psk_logged: the missing key was logged
 * @msk: the master session key of an authentication that succeeded and
 *       waits to be handed to the PON MAC
 * @msk_name: the name of @msk
 * @commit: @msk waits for the next poll, after the response to the Set of
 *          the OLT result status went out
 * @auth_status: the ONU authentication status since the latest activation,
 *               enum security_auth_status; the MIB instance shows it
 * @auth_name: the name of the master session key in use, zeros without one
 * @challenge_pending: the OLT wrote its crypto capabilities or its
 *                     challenge and no OLT result status ended the exchange
 *                     yet: state S1 of ITU-T G.988 Figure 9.13.11-2
 */
struct omci_security {
	uint8_t psk[OMCI_KEY_LEN];
	uint8_t msk[OMCI_KEY_LEN];
	uint8_t msk_name[OMCI_KEY_LEN];
	uint8_t auth_name[OMCI_KEY_LEN];
	uint8_t auth_status;
	bool commit;
	bool challenge_pending;
	bool psk_set;
	bool psk_logged;
};

extern const struct me_ops omci_security_ops;

void omci_aes_cmac(const uint8_t *key, const uint8_t *msg, size_t len,
		   uint8_t *mac);
void omci_security_psk_set(struct omci *omci, const uint8_t *psk);
void security_init(struct omci *omci);
void security_poll(struct omci *omci);
void security_session_end(struct omci *omci);
void omci_security_mib_reset(struct omci *omci);
bool omci_security_key_waits(const struct omci *omci);
void omci_security_key_commit(struct omci *omci);

#endif
