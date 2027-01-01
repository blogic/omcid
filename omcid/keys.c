// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: keys
 *
 * What the OMCI authentication of the core needs from the system: a random
 * source fit for keys; the PON MAC that takes the master session key and
 * the broadcast keys through libpon.
 */
#include <sys/random.h>

#include <errno.h>
#include <string.h>

#include "log.h"
#include "omcid.h"

/**
 * keys_random - fill a buffer from the random source of the kernel
 * @omci: the core
 * @buf: the buffer
 * @len: its length
 *
 * getrandom() blocks until the source is seeded, as a key needs.
 *
 * Return: 0, or -1 when the source fails.
 */
static int keys_random(struct omci *omci, uint8_t *buf, size_t len)
{
	while (len) {
		ssize_t got = getrandom(buf, len, 0);

		if (got < 0) {
			if (errno == EINTR)
				continue;
			LOG_E("authentication: no random bytes: %s",
			      strerror(errno));
			return -1;
		}
		buf += got;
		len -= got;
	}
	return 0;
}

/**
 * keys_msk_set - hand the master session key to the PON device
 * @omci: the core
 * @msk: the 16 key bytes
 *
 * The PON MAC switches the OMCI integrity key when it takes the key, so
 * the OMCI messages still queued for the OLT go first.
 *
 * Return: 0, -EAGAIN while the OMCI channel holds messages to send, or the
 * negative errno of libpon.
 */
static int keys_msk_set(struct omci *omci, const uint8_t *msk)
{
	struct omcid *onu = omci->priv;
	int ret;

	if (omcc_pending(&onu->omcc))
		return -EAGAIN;

	ret = pon_dev_msk_set(&onu->pon.lib, onu->pon.caps.dev_id, msk);
	if (ret)
		LOG_W("authentication: the master session key was refused: %s",
		      pon_error(&onu->pon.lib));
	return ret;
}

/**
 * keys_bcast_set - hand a broadcast key to the PON device or clear it
 * @omci: the core
 * @index: the key index, 1 or 2
 * @key: the 16 bytes, encrypted with the KEK, or NULL to clear the index
 *
 * Return: 0, or the negative errno of libpon.
 */
static int keys_bcast_set(struct omci *omci, unsigned int index,
			  const uint8_t *key)
{
	struct omcid *onu = omci->priv;
	uint32_t dev_id = onu->pon.caps.dev_id;
	int ret;

	if (key)
		ret = pon_bcast_key_set(&onu->pon.lib, dev_id, index, key);
	else
		ret = pon_bcast_key_del(&onu->pon.lib, dev_id, index);
	if (ret)
		LOG_W("broadcast key %u was refused: %s", index,
		      pon_error(&onu->pon.lib));
	return ret;
}

/**
 * omcid_keys_ops_set - install the key callbacks
 * @ops: the core's callbacks, filled in place
 */
void omcid_keys_ops_set(struct omci_ops *ops)
{
	ops->random = keys_random;
	ops->msk_set = keys_msk_set;
	ops->bcast_key_set = keys_bcast_set;
}
