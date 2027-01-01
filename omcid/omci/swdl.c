// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stdlib.h>
#include <string.h>

#include "omci.h"

static uint32_t crc_table[256];

/**
 * crc_table_init - fill the table of the CRC-32 on first use
 *
 * The generator polynomial is 0x04c11db7, most significant bit first.
 */
static void crc_table_init(void)
{
	unsigned int i, bit;

	if (crc_table[1])
		return;
	for (i = 0; i < 256; i++) {
		uint32_t crc = (uint32_t)i << 24;

		for (bit = 0; bit < 8; bit++)
			crc = (crc & 0x80000000u) ? (crc << 1) ^ 0x04c11db7u :
						    crc << 1;
		crc_table[i] = crc;
	}
}

/**
 * omci_crc32 - the ITU-T I.363.5 CRC-32, most significant bit first
 * @crc: the running value, SWDL_CRC_INIT to start
 * @data: the bytes
 * @len: how many
 *
 * The caller complements the final value.
 *
 * Return: the running value.
 */
uint32_t omci_crc32(uint32_t crc, const uint8_t *data, size_t len)
{
	size_t i;

	crc_table_init();
	for (i = 0; i < len; i++)
		crc = (crc << 8) ^ crc_table[(crc >> 24) ^ data[i]];
	return crc;
}

/**
 * swdl_reset - end a download and forget its state
 * @omci: the core
 *
 * The record of the images that passed their check and their versions
 * stays, because their files stay in the store.
 */
static void swdl_reset(struct omci *omci)
{
	struct omci_swdl *swdl = &omci->swdl;
	uint8_t versions[SW_IMAGES][SW_IMAGE_VERSION_LEN];
	uint8_t verified = swdl->verified;

	memcpy(versions, swdl->versions, sizeof(versions));
	free(swdl->window);
	memset(swdl, 0, sizeof(*swdl));
	swdl->verified = verified;
	memcpy(swdl->versions, versions, sizeof(versions));
}

/**
 * swdl_abort - abandon a download and discard its staged image
 * @omci: the core
 */
static void swdl_abort(struct omci *omci)
{
	struct omci_swdl *swdl = &omci->swdl;

	if (swdl->state != SWDL_IDLE && omci->ops->image_discard)
		omci->ops->image_discard(omci, swdl->instance);
	swdl_reset(omci);
}

/**
 * instance_valid - whether a software image instance is one of the ONU's
 * @instance: the instance; the upper byte is the slot, 0 for the ONU
 *
 * Return: true for the images 0 and 1 of the ONU itself.
 */
static bool instance_valid(uint16_t instance)
{
	return (instance >> 8) == 0 && (instance & 0xff) <= 1;
}

/**
 * image_bit - the bit of a software image in the verified record
 * @instance: the software image instance, 0 or 1
 *
 * Return: the bit.
 */
static uint8_t image_bit(uint16_t instance)
{
	return 1u << (instance & 0xff);
}

/**
 * image_version - the recorded version of a software image
 * @swdl: the download state
 * @instance: the software image instance, 0 or 1
 *
 * Return: the SW_IMAGE_VERSION_LEN bytes of the version.
 */
static uint8_t *image_version(struct omci_swdl *swdl, uint16_t instance)
{
	return swdl->versions[(instance & 0xff) % SW_IMAGES];
}

/**
 * image_version_write - write the recorded version into the instance
 * @swdl: the download state
 * @inst: the software image instance
 */
static void image_version_write(struct omci_swdl *swdl, struct mib_inst *inst)
{
	uint8_t *version = mib_attr_ptr(inst, SW_IMAGE_VERSION);

	if (version)
		memcpy(version, image_version(swdl, inst->instance),
		       SW_IMAGE_VERSION_LEN);
}

/**
 * responders_put - write a list of one responding instance
 * @reply: the response
 * @instance: the software image instance
 * @result: its result
 */
static void responders_put(struct omci_msg *reply, uint16_t instance,
			   int result)
{
	omci_msg_put_u8(reply, 1);
	omci_msg_put_u16(reply, instance);
	omci_msg_put_u8(reply, result);
}

/**
 * act_start - execute a start software download
 * @omci: the core
 * @inst: the software image instance
 * @req: the request
 * @reply: the response
 *
 * A download in progress is discarded. The image is marked not valid once
 * the platform took the new download; a start refused before that leaves
 * a checked image valid, because its file stays in the store.
 *
 * Return: the result code; the response contents are written on success.
 */
static int act_start(struct omci *omci, struct mib_inst *inst,
		     const struct omci_frame *req, struct omci_msg *reply)
{
	struct omci_swdl *swdl = &omci->swdl;
	uint32_t size;
	unsigned int window;

	if (req->len < 5)
		return OMCI_RESULT_PARAMETER_ERROR;
	if (mib_attr_uint(inst, SW_IMAGE_ACTIVE) ||
	    mib_attr_uint(inst, SW_IMAGE_COMMITTED))
		return OMCI_RESULT_PROCESSING_ERROR;

	swdl_abort(omci);
	size = omci_get_u32(req->data + 1);
	if (!size)
		return OMCI_RESULT_PARAMETER_ERROR;
	if (!omci->ops->image_begin ||
	    omci->ops->image_begin(omci, inst->instance, size))
		return OMCI_RESULT_PROCESSING_ERROR;

	window = req->data[0] + 1;
	if (req->extended && window > SWDL_WINDOW_EXTENDED_MAX)
		window = SWDL_WINDOW_EXTENDED_MAX;

	swdl->state = SWDL_DOWNLOADING;
	swdl->instance = inst->instance;
	swdl->image_size = size;
	swdl->window_size = window - 1;
	swdl->crc = SWDL_CRC_INIT;
	swdl->verify_result = -1;
	swdl->last_activity = omci_now(omci);
	swdl->verified &= ~image_bit(inst->instance);
	memset(image_version(swdl, inst->instance), 0, SW_IMAGE_VERSION_LEN);
	mib_attr_uint_set(inst, SW_IMAGE_VALID, 0);

	omci_msg_put_u8(reply, OMCI_RESULT_OK);
	omci_msg_put_u8(reply, swdl->window_size);
	responders_put(reply, inst->instance, OMCI_RESULT_OK);
	return OMCI_RESULT_OK;
}

/**
 * window_alloc - make room for a window of the sections that arrive
 * @swdl: the download
 * @extended: the section that arrived is of the extended message set
 *
 * The start of the download fixed the number of sections in a window. The
 * OLT may send the sections in the other message set (ITU-T G.988 clause
 * I.3.2.1), so the room follows the section size of the set in use. What
 * the window holds already is kept.
 *
 * Return: 0, or -1 when there is no memory for it.
 */
static int window_alloc(struct omci_swdl *swdl, bool extended)
{
	size_t section = SWDL_SECTION_BASELINE;
	uint8_t *window;
	size_t cap;

	if (extended)
		section = SWDL_SECTION_EXTENDED;
	cap = section * ((size_t)swdl->window_size + 1);

	if (swdl->window && swdl->window_cap >= cap)
		return 0;
	window = realloc(swdl->window, cap);
	if (!window)
		return -1;
	swdl->window = window;
	swdl->window_cap = cap;
	return 0;
}

/**
 * window_reset - start a new window
 * @swdl: the download
 */
static void window_reset(struct omci_swdl *swdl)
{
	swdl->window_bytes = 0;
	swdl->next_section = 0;
	swdl->window_error = false;
}

/**
 * act_section - execute a download section
 * @omci: the core
 * @inst: the software image instance
 * @req: the request
 * @reply: the response
 *
 * A section with AR ends the window: the window is stored and answered.
 *
 * Return: the result code.
 */
static int act_section(struct omci *omci, struct mib_inst *inst,
		       const struct omci_frame *req, struct omci_msg *reply)
{
	struct omci_swdl *swdl = &omci->swdl;
	uint8_t section;
	size_t len;
	int result = OMCI_RESULT_OK;

	if (req->len < 1)
		return OMCI_RESULT_PARAMETER_ERROR;
	section = req->data[0];
	if (swdl->state != SWDL_DOWNLOADING ||
	    inst->instance != swdl->instance) {
		omci_msg_put_u8(reply, OMCI_RESULT_PROCESSING_ERROR);
		omci_msg_put_u8(reply, section);
		return OMCI_RESULT_PROCESSING_ERROR;
	}
	swdl->last_activity = omci_now(omci);

	if (window_alloc(swdl, req->extended)) {
		swdl_abort(omci);
		omci_msg_put_u8(reply, OMCI_RESULT_PROCESSING_ERROR);
		omci_msg_put_u8(reply, section);
		return OMCI_RESULT_PROCESSING_ERROR;
	}

	if (section != swdl->next_section || section > swdl->window_size) {
		swdl->window_error = true;
	} else {
		len = req->len - 1;
		if (swdl->received + swdl->window_bytes + len >
		    swdl->image_size)
			len = swdl->image_size - swdl->received -
			      swdl->window_bytes;
		if (swdl->window_bytes + len <= swdl->window_cap) {
			memcpy(swdl->window + swdl->window_bytes,
			       req->data + 1, len);
			swdl->window_bytes += len;
		} else {
			swdl->window_error = true;
		}
		swdl->next_section++;
	}

	if (!req->ar)
		return OMCI_RESULT_OK;

	if (swdl->window_error) {
		result = OMCI_RESULT_PROCESSING_ERROR;
	} else if (omci->ops->image_write &&
		   omci->ops->image_write(omci, swdl->instance, swdl->received,
					  swdl->window, swdl->window_bytes)) {
		result = OMCI_RESULT_PROCESSING_ERROR;
	} else {
		swdl->crc = omci_crc32(swdl->crc, swdl->window,
				       swdl->window_bytes);
		swdl->received += swdl->window_bytes;
	}
	window_reset(swdl);
	omci_msg_put_u8(reply, result);
	omci_msg_put_u8(reply, section);
	return result;
}

/**
 * act_end - execute an end software download
 * @omci: the core
 * @inst: the software image instance
 * @req: the request
 * @reply: the response
 *
 * The size and the CRC are checked and the image check starts; until it
 * reports, the answer is device busy. The size and the CRC are checked again
 * on every end that follows, so an end with a size or a CRC that does not
 * match aborts the download in the check too (ITU-T G.988 clause I.3.2.1).
 * A valid image takes the version the check reported, null when it
 * reported none; the image hash stays zero.
 *
 * Return: the result code.
 */
static int act_end(struct omci *omci, struct mib_inst *inst,
		   const struct omci_frame *req, struct omci_msg *reply)
{
	struct omci_swdl *swdl = &omci->swdl;
	uint32_t crc, size;
	int result;

	if (req->len < 8)
		return OMCI_RESULT_PARAMETER_ERROR;
	if (swdl->state == SWDL_IDLE || inst->instance != swdl->instance)
		return OMCI_RESULT_PROCESSING_ERROR;

	crc = omci_get_u32(req->data);
	size = omci_get_u32(req->data + 4);
	swdl->last_activity = omci_now(omci);

	if (size != swdl->image_size ||
	    swdl->received != swdl->image_size ||
	    crc != (swdl->crc ^ 0xffffffffu)) {
		swdl_abort(omci);
		return OMCI_RESULT_PROCESSING_ERROR;
	}
	if (swdl->state == SWDL_DOWNLOADING) {
		if (!omci->ops->image_verify ||
		    omci->ops->image_verify(omci, swdl->instance,
					    swdl->image_size)) {
			swdl_abort(omci);
			return OMCI_RESULT_PROCESSING_ERROR;
		}
		swdl->state = SWDL_VERIFYING;
		swdl->verify_start = swdl->last_activity;
	}

	if (swdl->verify_result < 0)
		return OMCI_RESULT_DEVICE_BUSY;
	result = swdl->verify_result ? OMCI_RESULT_PROCESSING_ERROR :
				       OMCI_RESULT_OK;
	if (result == OMCI_RESULT_OK) {
		image_version_write(swdl, inst);
		mib_attr_uint_set(inst, SW_IMAGE_VALID, 1);
		swdl->verified |= image_bit(inst->instance);
		swdl_reset(omci);
	} else {
		swdl_abort(omci);
	}
	omci_msg_put_u8(reply, result);
	responders_put(reply, inst->instance, result);
	return result;
}

/**
 * swdl_action - execute a software image message
 * @omci: the core
 * @inst: the software image instance the message names
 * @req: the request
 * @reply: the response, positioned at the start of the contents
 *
 * Writes the response contents itself. Activate and commit answer command
 * processing error: the state model of ITU-T G.988 clause I.3.1 stops at
 * a verified image until the board can boot a second one.
 *
 * Return: the result code.
 */
int swdl_action(struct omci *omci, struct mib_inst *inst,
		const struct omci_frame *req, struct omci_msg *reply)
{
	int result;

	if (!instance_valid(inst->instance)) {
		omci_msg_put_u8(reply, OMCI_RESULT_UNKNOWN_INSTANCE);
		return OMCI_RESULT_UNKNOWN_INSTANCE;
	}

	switch (req->mt) {
	case OMCI_MT_START_SW_DOWNLOAD:
		result = act_start(omci, inst, req, reply);
		break;
	case OMCI_MT_DOWNLOAD_SECTION:
		result = act_section(omci, inst, req, reply);
		break;
	case OMCI_MT_END_SW_DOWNLOAD:
		result = act_end(omci, inst, req, reply);
		break;
	case OMCI_MT_ACTIVATE_IMAGE:
	case OMCI_MT_COMMIT_IMAGE:
		result = OMCI_RESULT_PROCESSING_ERROR;
		break;
	default:
		result = OMCI_RESULT_NOT_SUPPORTED;
		break;
	}
	if (!omci_msg_content_len(reply))
		omci_msg_put_u8(reply, result);
	return result;
}

/**
 * omci_swdl_verified - the daemon reports the result of the image check
 * @omci: the core
 * @instance: the software image instance
 * @ok: true when the staged image passed
 * @version: the version of the image, or NULL when the check found none;
 *           cut at SW_IMAGE_VERSION_LEN bytes
 *
 * The next end software download from the OLT carries the result.
 */
void omci_swdl_verified(struct omci *omci, uint16_t instance, bool ok,
			const char *version)
{
	struct omci_swdl *swdl = &omci->swdl;
	uint8_t *record;

	if (swdl->state != SWDL_VERIFYING || swdl->instance != instance)
		return;
	swdl->verify_result = ok ? 0 : 1;
	swdl->last_activity = omci_now(omci);
	record = image_version(swdl, instance);
	memset(record, 0, SW_IMAGE_VERSION_LEN);
	if (ok && version)
		memcpy(record, version, strnlen(version, SW_IMAGE_VERSION_LEN));
}

/**
 * swdl_poll - abandon a download the OLT stopped feeding
 * @omci: the core
 * @now: the current time in milliseconds
 *
 * A check of the image that has not ended after SWDL_VERIFY_TIMEOUT_MS
 * abandons the download too, however often the OLT asks for its end.
 */
void swdl_poll(struct omci *omci, uint64_t now)
{
	struct omci_swdl *swdl = &omci->swdl;

	if (swdl->state == SWDL_IDLE)
		return;
	if (swdl->state == SWDL_VERIFYING && swdl->verify_result < 0) {
		if (now - swdl->verify_start >= SWDL_VERIFY_TIMEOUT_MS)
			swdl_abort(omci);
		return;
	}
	if (now - swdl->last_activity >= SWDL_TIMEOUT_MS)
		swdl_abort(omci);
}

/**
 * swdl_mib_seeded - mark the checked images valid in a new MIB
 * @omci: the core, whose MIB was seeded again
 *
 * A software image instance validates its image when it is instantiated
 * (ITU-T G.988 clause 9.1.4). An image that passed its check at the end of
 * a download is still in the store after a MIB reset, with its version.
 */
void swdl_mib_seeded(struct omci *omci)
{
	struct mib_inst *inst;
	uint16_t instance;

	for (instance = 0; instance <= 1; instance++) {
		if (!(omci->swdl.verified & image_bit(instance)))
			continue;
		inst = mib_inst_find(&omci->mib, ME_CLASS_SOFTWARE_IMAGE,
				     instance);
		if (!inst)
			continue;
		image_version_write(&omci->swdl, inst);
		mib_attr_uint_set(inst, SW_IMAGE_VALID, 1);
	}
}

/**
 * swdl_free - drop the download state and its staged image
 * @omci: the core
 */
void swdl_free(struct omci *omci)
{
	swdl_abort(omci);
}
