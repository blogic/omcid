/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: software image download
 *
 * Software image download as ITU-T G.988 clauses 9.1.4 and I.3 describe
 * it: windows of sections; the ITU-T I.363.5 CRC-32; the image state
 * machine up to a verified image. Activate and commit are refused until
 * the board has a second image slot.
 */
#ifndef OMCI_SWDL_H
#define OMCI_SWDL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "frame.h"
#include "mib.h"

#define SWDL_SECTION_BASELINE	31
#define SWDL_SECTION_EXTENDED	(OMCI_EXTENDED_CONTENTS_MAX - 1)
#define SWDL_WINDOW_EXTENDED_MAX 32
#define SWDL_TIMEOUT_MS		60000
#define SWDL_VERIFY_TIMEOUT_MS	(5 * 60 * 1000)
#define SWDL_CRC_INIT		0xffffffffu

#define SW_IMAGE_VERSION	1
#define SW_IMAGE_COMMITTED	2
#define SW_IMAGE_ACTIVE		3
#define SW_IMAGE_VALID		4

#define SW_IMAGE_VERSION_LEN	14
#define SW_IMAGES		2

struct omci;

/**
 * enum swdl_state - the state of a software download
 * @SWDL_IDLE: no download runs
 * @SWDL_DOWNLOADING: the OLT sends windows of sections
 * @SWDL_VERIFYING: the image is complete; the daemon checks it
 */
enum swdl_state {
	SWDL_IDLE,
	SWDL_DOWNLOADING,
	SWDL_VERIFYING,
};

/**
 * struct omci_swdl - the software download state of the core
 * @window: the sections of the current window
 * @window_cap: the size of @window
 * @last_activity: the last message of the download, in ms of omci_now()
 * @verify_start: when the check of the image began, in ms of omci_now()
 * @image_size: the image size of the start software download
 * @received: the image bytes stored so far
 * @window_bytes: the bytes in @window
 * @crc: the running CRC-32 of the stored bytes
 * @instance: the software image instance of the download
 * @window_size: the number of the last section of a window, the window
 *               size of the start response minus 1
 * @next_section: the section number the window expects next
 * @state: enum swdl_state
 * @window_error: a section of the current window was lost or out of order
 * @verify_result: the result of the image check: -1 while it runs, 0 when
 *                 the image passed, 1 when it failed
 * @verified: the image instances whose image passed its check, one bit
 *            per instance
 * @versions: per image instance, the version the check reported, padded
 *            with zeros; all zeros when it reported none
 */
struct omci_swdl {
	uint8_t *window;
	size_t window_cap;
	uint64_t last_activity;
	uint64_t verify_start;
	uint32_t image_size;
	uint32_t received;
	uint32_t window_bytes;
	uint32_t crc;
	uint16_t instance;
	uint8_t window_size;
	uint8_t next_section;
	uint8_t state;
	bool window_error;
	int verify_result;
	uint8_t verified;
	uint8_t versions[SW_IMAGES][SW_IMAGE_VERSION_LEN];
};

uint32_t omci_crc32(uint32_t crc, const uint8_t *data, size_t len);
int swdl_action(struct omci *omci, struct mib_inst *inst,
		const struct omci_frame *req, struct omci_msg *reply);
void swdl_poll(struct omci *omci, uint64_t now);
void swdl_free(struct omci *omci);
void swdl_mib_seeded(struct omci *omci);
void omci_swdl_verified(struct omci *omci, uint16_t instance, bool ok,
			const char *version);

#endif
