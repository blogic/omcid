// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "log.h"
#include "omcid.h"

#ifndef OMCID_SESSION_RECORD
#define OMCID_SESSION_RECORD	"/var/run/omcid.session"
#endif

struct session_record {
	unsigned int ends;
	uint64_t last;
};

static void record_read(struct session_record *record, uint64_t now)
{
	FILE *file = fopen(OMCID_SESSION_RECORD, "r");
	int matched;

	memset(record, 0, sizeof(*record));
	if (!file)
		return;
	matched = fscanf(file, "%u %" SCNu64, &record->ends, &record->last);
	fclose(file);
	if (matched != 2 || now - record->last >= OMCID_SESSION_WINDOW_MS)
		record->ends = 0;
}

static int record_write(const struct session_record *record)
{
	FILE *file = fopen(OMCID_SESSION_RECORD, "w");
	int written;

	if (!file)
		return -1;
	written = fprintf(file, "%u %" PRIu64 "\n", record->ends, record->last);
	if (fclose(file) || written < 0)
		return -1;
	return 0;
}

static void session_wait(struct omcid *onu, uint64_t ms)
{
	onu->session_waits = true;
	ob_timer_set(onu->session_retry, ms);
	LOG_N("the OLT session ends in %" PRIu64 " s unless the OLT provisions the ONU before",
	      ms / 1000);
}

static int session_finish(struct omcid *onu, unsigned int ends,
			  bool record_needed)
{
	struct session_record record = {
		.ends = ends + 1,
		.last = omcid_now(),
	};
	int err = record_write(&record);

	if (err)
		LOG_E("cannot write %s: %s", OMCID_SESSION_RECORD,
		      strerror(errno));
	if ((err && record_needed) || omcid_session_end(onu)) {
		session_wait(onu, OMCID_SESSION_WINDOW_MS);
		return -1;
	}
	onu->session_ends = record.ends;
	onu->session_kept = false;
	return 0;
}

/**
 * omcid_session_ploam - whether the OLT has a session with the ONU
 * @ploam: the PLOAM state
 *
 * Return: true in O5 and O6.
 */
bool omcid_session_ploam(uint32_t ploam)
{
	return ploam == PON_PLOAM_STATE_O5 || ploam == PON_PLOAM_STATE_O6;
}

static bool session_stale(const struct omcid *onu)
{
	return onu->apply.closed && !onu->apply.settling &&
	       omcid_session_ploam(onu->pon.caps.ploam);
}

/**
 * omcid_session_retry - end the OLT session that the start kept
 * @priv: the daemon
 */
void omcid_session_retry(void *priv)
{
	struct omcid *onu = priv;
	bool waited = onu->session_waits;

	onu->session_waits = false;
	if (waited && (!session_stale(onu) || session_finish(onu, 0, false)))
		return;
	if (omcid_identity_apply(onu))
		ob_timer_set(onu->session_retry, OMCID_IDENTITY_RETRY_MS);
}

/**
 * omcid_session_renew - end an OLT session that omcid has no MIB for
 * @onu: the daemon, at its start, before omcid_identity_apply()
 *
 * An OLT provisions an ONU after it ranged it. A daemon that starts in O5 or
 * O6 has a new MIB, but the OLT sees no change and sends nothing. The link
 * stops here, and the identity request that follows starts it again. No other
 * state has a session to end. In O7 only the OLT releases the ONU. A link
 * that is not enabled stays as it is.
 *
 * A daemon that crashes comes back at the rate of the process manager. The
 * number of sessions ended goes into a file, which only a clean stop removes.
 * After OMCID_SESSION_ENDS_MAX ends, less than OMCID_SESSION_WINDOW_MS apart,
 * the session stays until the window is over, see omcid_session_retry().
 */
void omcid_session_renew(struct omcid *onu)
{
	const struct pon_caps *caps = &onu->pon.caps;
	struct session_record record;
	uint64_t now = omcid_now();

	record_read(&record, now);
	onu->session_ends = record.ends;
	if (omcid_pon_dev_refresh(&onu->pon))
		LOG_W("cannot read the PON device again, its last state counts: %s",
		      pon_error(&onu->pon.lib));
	if (!caps->enable || !onu->cfg.serial_set ||
	    !omcid_session_ploam(caps->ploam))
		return;
	onu->session_kept = true;
	if (record.ends >= OMCID_SESSION_ENDS_MAX) {
		LOG_W("the MIB is empty, but omcid ended %u OLT sessions after crashes, this one stays",
		      record.ends);
		session_wait(onu, record.last + OMCID_SESSION_WINDOW_MS - now);
		return;
	}
	session_finish(onu, record.ends, true);
}

/**
 * omcid_session_record_clear - forget the sessions ended, at a clean stop
 */
void omcid_session_record_clear(void)
{
	unlink(OMCID_SESSION_RECORD);
}
