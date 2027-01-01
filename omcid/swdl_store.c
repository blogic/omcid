// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: image store
 *
 * Where a downloaded software image goes: the image store of the backend,
 * one slot per software image instance.
 */
#include "log.h"
#include "omcid.h"

#define SWDL_SLOT_MASK	0xff
#define SWDL_SLOT_LAST	1

/**
 * store_is_open - whether the store takes sections of an instance
 * @onu: the daemon
 * @instance: the software image instance
 *
 * Return: true while a download into @instance is open.
 */
static bool store_is_open(const struct omcid *onu, uint16_t instance)
{
	return onu->swdl.open && onu->swdl.instance == instance;
}

/**
 * store_begin - open the slot of an instance for a download
 * @omci: the core
 * @instance: the software image instance
 * @size: the size of the image
 *
 * Return: 0, or -1 when the backend refused.
 */
static int store_begin(struct omci *omci, uint16_t instance, uint32_t size)
{
	struct omcid *onu = omci->priv;

	if (ob_image_begin(instance & SWDL_SLOT_MASK, size))
		return -1;
	onu->swdl.instance = instance;
	onu->swdl.open = true;
	return 0;
}

/**
 * store_write - write a part of the image
 * @omci: the core
 * @instance: the software image instance
 * @offset: the offset of @data in the image
 * @data: the bytes
 * @len: the length of @data
 *
 * Return: 0, or -1 when no download into @instance is open or the backend
 * refused.
 */
static int store_write(struct omci *omci, uint16_t instance, uint32_t offset,
		       const uint8_t *data, size_t len)
{
	struct omcid *onu = omci->priv;

	if (!store_is_open(onu, instance))
		return -1;
	return ob_image_write(instance & SWDL_SLOT_MASK, offset, data, len) ?
	       -1 : 0;
}

/**
 * verify_done - hand the result of the image check to the core
 * @priv: the daemon
 * @slot: the slot the backend checked
 * @ok: the image is valid
 * @version: the version of the image, NULL when the check found none
 *
 * Context: the event loop.
 */
static void verify_done(void *priv, unsigned int slot, bool ok,
			const char *version)
{
	struct omcid *onu = priv;

	omci_swdl_verified(&onu->omci, onu->swdl.instance, ok, version);
}

/**
 * store_verify - close the download and have the backend check the image
 * @omci: the core
 * @instance: the software image instance
 * @size: the size of the image
 *
 * The result comes later through verify_done().
 *
 * Return: 0, or -1 when no download into @instance is open or the backend
 * refused.
 */
static int store_verify(struct omci *omci, uint16_t instance, uint32_t size)
{
	struct omcid *onu = omci->priv;

	if (!store_is_open(onu, instance))
		return -1;
	onu->swdl.open = false;
	return ob_image_verify(instance & SWDL_SLOT_MASK, verify_done, onu) ?
	       -1 : 0;
}

/**
 * store_discard - drop the image of an instance
 * @omci: the core
 * @instance: the software image instance
 */
static void store_discard(struct omci *omci, uint16_t instance)
{
	struct omcid *onu = omci->priv;

	onu->swdl.open = false;
	ob_image_discard(instance & SWDL_SLOT_MASK);
}

/**
 * omcid_swdl_ops_set - install the image storage callbacks
 * @ops: the core's callbacks, filled in place
 */
void omcid_swdl_ops_set(struct omci_ops *ops)
{
	ops->image_begin = store_begin;
	ops->image_write = store_write;
	ops->image_verify = store_verify;
	ops->image_discard = store_discard;
}

/**
 * omcid_swdl_init - prepare the storage state
 * @onu: the daemon
 *
 * The record of a checked image does not survive a restart of the daemon,
 * so the images an earlier run left in the store are discarded: nothing
 * would use them again. The store holds them in memory.
 */
void omcid_swdl_init(struct omcid *onu)
{
	unsigned int slot;

	onu->swdl.open = false;
	for (slot = 0; slot <= SWDL_SLOT_LAST; slot++)
		ob_image_discard(slot);
}
