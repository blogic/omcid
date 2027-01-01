// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: olt-sim
 *
 * The OLT side of an OMCI session against the core of the daemon, its
 * seeded MIB and its class hooks, driven by a text script. A script is
 * either written by hand or converted from a capture of the omcid_omci
 * udebug ring by scripts/omci-replay.py, so a lab session replays on the
 * host.
 */
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "omci/swdl.h"
#include "omcid.h"
#include "optics.h"
#include "seed.h"

#define SIM_TX_MAX		4096
#define SIM_SYSFS_NET		"/dev/null"
#define SIM_LINE_MAX		8192
#define SIM_SECTION		31
#define SIM_WINDOW_DEFAULT	32
#define SIM_IMAGE_MAX		(64 * 1024 * 1024)
#define SIM_ATTR_OFFSET		3
#define SIM_WORD_MAX		32
#define SIM_CTL_BUF		(2 * OMCI_PDU_MAX + 128)
#define SIM_TIMEOUT_DEFAULT	2000

/**
 * struct sim_pdu - one PDU the ONU sent
 * @data: the bytes
 * @len: the length
 */
struct sim_pdu {
	uint8_t data[OMCI_PDU_MAX];
	size_t len;
};

/**
 * struct sim - the state of the simulated OLT and platform
 * @now: the clock in milliseconds
 * @tx: the ring of PDUs the ONU sent
 * @tx_head: the next PDU of @tx to compare
 * @tx_tail: the next free slot of @tx
 * @image: the software image being downloaded
 * @image_size: the size of @image
 * @verify_pending: the image instance whose check the core waits for, or 0
 * @tci: the TCI of the last request built from a script command
 * @last_result: the result byte of the last response
 * @last_result_set: @last_result belongs to the last request
 * @line: the script line being run
 * @commands: the requests delivered
 * @mismatches: the script lines whose expectation failed
 * @autonomous: the notifications skipped without a compare
 * @mib_changes: the calls of the MIB change callback
 * @mib_resets: the calls of the MIB reset callback
 * @alloc_fail: the calloc() from now that fails, or 0 for none
 * @optics: the values the optical module reads
 * @tx_refuse: when set and it returns true, the transport refuses the PDU
 *             the ONU sends, as a full queue does; fuzz-rx rolls it
 * @script: the path of the script, or "-" for stdin
 * @last_slot: the response the last request with AR got, in @tx
 * @ctl: the control socket of pon-olt in wire mode, else -1
 * @serial: the serial number of the ONU driven over the wire
 * @timeout_ms: how long a wire mode command waits for the ONU
 * @ctl_buf: what the control socket delivered before a full line
 * @ctl_len: how much of @ctl_buf is used
 * @onu_step: the activation step pon-olt last reported for the ONU
 */
struct sim {
	uint64_t now;
	struct sim_pdu tx[SIM_TX_MAX];
	unsigned int tx_head;
	unsigned int tx_tail;
	uint8_t *image;
	uint32_t image_size;
	int verify_pending;
	uint16_t tci;
	uint8_t last_result;
	bool last_result_set;
	unsigned int line;
	unsigned int commands;
	unsigned int mismatches;
	unsigned int autonomous;
	unsigned int mib_changes;
	unsigned int mib_resets;
	unsigned int alloc_fail;
	struct optics optics;
	uint32_t gem_id;
	bool gem_encrypted;
	bool gem_encrypted_set;
	bool (*tx_refuse)(void);
	const char *script;
	struct sim_pdu *last_slot;
	int ctl;
	const char *serial;
	unsigned int timeout_ms;
	char ctl_buf[SIM_CTL_BUF];
	size_t ctl_len;
	char onu_step[SIM_WORD_MAX];
};

struct omcid omcid;
static struct sim sim;
static struct seed_caps sim_caps = {
	.max_tconts = 32,
	.max_gems = 256,
	.mode = PON_MODE_XGS_PON,
	.omcc_version = OMCC_VERSION_BASELINE,
};
static unsigned int sim_unis = 1;

/**
 * omcid_now - the clock of the daemon
 *
 * Return: the simulated time in milliseconds.
 */
uint64_t omcid_now(void)
{
	return sim.now;
}

/**
 * omcid_pon_dev_refresh - read the PON device of the kernel
 * @pon: the PON state, marked present
 *
 * Return: 0.
 */
int omcid_pon_dev_refresh(struct omcid_pon *pon)
{
	pon->caps.present = true;
	return 0;
}

/**
 * omcid_pon_gem_encrypted - the encryption state the script gave a GEM port
 * @pon: the PON state, ignored
 * @gem_id: the GEM port
 *
 * Return: 0 or 1 for the port of the encrypted command, else -1.
 */
int omcid_pon_gem_encrypted(struct omcid_pon *pon, uint32_t gem_id)
{
	if (!sim.gem_encrypted_set || sim.gem_id != gem_id)
		return -1;
	return sim.gem_encrypted;
}

/**
 * optics_read - the diagnostics the script gave the optical module
 * @name: the hwmon name, ignored
 * @out: filled on success
 *
 * Return: 0 after an optics command with values, -1 before it or after
 * optics off.
 */
int optics_read(const char *name, struct optics *out)
{
	*out = sim.optics;

	return sim.optics.valid ? 0 : -1;
}

void *__real_calloc(size_t count, size_t size);

/**
 * __wrap_calloc - calloc() with a failure the script can ask for
 * @count: the number of members
 * @size: the size of a member
 *
 * olt-sim links with --wrap=calloc, so that every calloc() of the core and
 * of the class hooks comes here.
 *
 * Return: what calloc() returns, or NULL for the allocation that the
 * alloc command named.
 */
void *__wrap_calloc(size_t count, size_t size)
{
	if (sim.alloc_fail && !--sim.alloc_fail)
		return NULL;
	return __real_calloc(count, size);
}

/**
 * sim_now - the clock of the core
 * @omci: the core
 *
 * Return: the simulated time in milliseconds.
 */
static uint64_t sim_now(struct omci *omci)
{
	return sim.now;
}

/**
 * sim_tx - keep a PDU the ONU sends for the script to compare
 * @omci: the core
 * @pdu: the message
 * @len: its length
 * @high: unused
 *
 * Return: 0, or -1 for a PDU longer than OMCI_PDU_MAX or one that
 * @sim.tx_refuse refuses.
 */
static int sim_tx(struct omci *omci, const uint8_t *pdu, size_t len, bool high)
{
	struct sim_pdu *slot;

	if (len > OMCI_PDU_MAX)
		return -1;
	if (sim.tx_refuse && sim.tx_refuse())
		return -1;
	if (sim.tx_tail - sim.tx_head >= SIM_TX_MAX)
		sim.tx_head++;
	slot = &sim.tx[sim.tx_tail++ % SIM_TX_MAX];
	memcpy(slot->data, pdu, len);
	slot->len = len;
	return 0;
}

/**
 * sim_seed - seed the MIB the daemon seeds
 * @omci: the core
 */
static void sim_seed(struct omci *omci)
{
	seed_mib(omci, &omcid.cfg, &sim_caps);
}

/**
 * sim_changed - count a change of the MIB
 * @omci: the core
 */
static void sim_changed(struct omci *omci)
{
	sim.mib_changes++;
}

/**
 * sim_reset - count a MIB reset
 * @omci: the core
 */
static void sim_reset(struct omci *omci)
{
	sim.mib_resets++;
}

/**
 * sim_reboot - print that the ONU would reboot
 * @omci: the core
 */
static void sim_reboot(struct omci *omci)
{
	printf("%u: the ONU would reboot\n", sim.line);
}

/**
 * sim_pm_read - the counters of a PM instance, of which olt-sim has none
 * @omci: the core
 * @inst: the PM instance
 * @counters: never written
 *
 * Return: -1.
 */
static int sim_pm_read(struct omci *omci, struct mib_inst *inst,
		       uint64_t *counters)
{
	return -1;
}

/**
 * sim_image_begin - make room for a software image
 * @omci: the core
 * @instance: the software image instance
 * @size: the size of the image
 *
 * Return: 0, or -1 when the image is larger than SIM_IMAGE_MAX or the
 * memory is missing.
 */
static int sim_image_begin(struct omci *omci, uint16_t instance, uint32_t size)
{
	if (size > SIM_IMAGE_MAX)
		return -1;
	free(sim.image);
	sim.image = calloc(1, size ? size : 1);
	sim.image_size = size;
	return sim.image ? 0 : -1;
}

/**
 * sim_image_write - store a part of the software image
 * @omci: the core
 * @instance: the software image instance
 * @offset: the position of the part in the image
 * @data: the part
 * @len: its length
 *
 * Return: 0, or -1 when no image is open or the part ends past it.
 */
static int sim_image_write(struct omci *omci, uint16_t instance,
			   uint32_t offset, const uint8_t *data, size_t len)
{
	if (!sim.image || offset + len > sim.image_size)
		return -1;
	memcpy(sim.image + offset, data, len);
	return 0;
}

/**
 * sim_image_verify - start the check of the downloaded image
 * @omci: the core
 * @instance: the software image instance
 * @size: the size of the image
 *
 * The check ends when the download command reports it to the core.
 *
 * Return: 0.
 */
static int sim_image_verify(struct omci *omci, uint16_t instance, uint32_t size)
{
	sim.verify_pending = instance;
	return 0;
}

/**
 * sim_image_discard - drop the downloaded image
 * @omci: the core
 * @instance: the software image instance
 */
static void sim_image_discard(struct omci *omci, uint16_t instance)
{
	free(sim.image);
	sim.image = NULL;
}

static const struct omci_ops sim_ops = {
	.now_ms = sim_now,
	.tx = sim_tx,
	.seed = sim_seed,
	.mib_changed = sim_changed,
	.mib_reset = sim_reset,
	.reboot = sim_reboot,
	.pm_read = sim_pm_read,
	.image_begin = sim_image_begin,
	.image_write = sim_image_write,
	.image_verify = sim_image_verify,
	.image_discard = sim_image_discard,
};

/**
 * sim_config - the configuration of the simulated ONU
 * @cfg: filled with a serial number, versions, a VEIP and the subscriber
 *	 ports that -U names, one without it
 */
static void sim_config(struct omcid_config *cfg)
{
	unsigned int i;

	memset(cfg, 0, sizeof(*cfg));
	memcpy(cfg->serial, "ADTN\x00\x00\x00\x01", 8);
	cfg->serial_set = true;
	snprintf(cfg->version, sizeof(cfg->version), "OpenWrt");
	snprintf(cfg->manufacturer, sizeof(cfg->manufacturer), "OpenWrt");
	cfg->veip = true;
	snprintf(cfg->veip_device, sizeof(cfg->veip_device), "pon0");
	for (i = 0; i < sim_unis; i++)
		snprintf(cfg->uni[i].device, sizeof(cfg->uni[i].device),
			 "lan%u", i + 1);
	cfg->n_uni = sim_unis;
	cfg->n_iphost = 1;
}

/**
 * hex_nibble - the value of a hex digit
 * @digit: the character
 *
 * Return: 0 to 15, or -1 for a character that is no hex digit.
 */
static int hex_nibble(int digit)
{
	if (digit >= '0' && digit <= '9')
		return digit - '0';
	digit = tolower(digit);
	if (digit >= 'a' && digit <= 'f')
		return digit - 'a' + 10;
	return -1;
}

/**
 * hex_decode - decode the hex bytes of a script line
 * @text: the hex text; blank space is skipped, ".." matches any byte
 * @data: the decoded bytes
 * @care: 1 for each byte to compare, 0 for each ".."
 * @max: the size of @data and @care
 *
 * Return: the number of bytes, or -1 for bad or too many digits.
 */
static int hex_decode(const char *text, uint8_t *data, uint8_t *care,
		      size_t max)
{
	size_t n = 0;
	int hi, lo;

	while (*text) {
		if (isspace((unsigned char)*text)) {
			text++;
			continue;
		}
		if (n >= max || !text[1])
			return -1;
		if (text[0] == '.' && text[1] == '.') {
			data[n] = 0;
			care[n++] = 0;
			text += 2;
			continue;
		}
		hi = hex_nibble(text[0]);
		lo = hex_nibble(text[1]);
		if (hi < 0 || lo < 0)
			return -1;
		data[n] = hi << 4 | lo;
		care[n++] = 1;
		text += 2;
	}
	return n;
}

/**
 * hex_print - print bytes in hex on one line
 * @what: the label in front of them
 * @data: the bytes
 * @len: their number
 */
static void hex_print(const char *what, const uint8_t *data, size_t len)
{
	size_t i;

	printf("  %s ", what);
	for (i = 0; i < len; i++)
		printf("%02x", data[i]);
	printf("\n");
}

/**
 * autonomous - whether a PDU is a notification
 * @slot: the PDU
 *
 * Return: true for TCI 0.
 */
static bool autonomous(const struct sim_pdu *slot)
{
	return slot->len >= 2 && !omci_get_u16(slot->data);
}

/**
 * mismatch - count and print a failed expectation of the script
 * @why: the reason
 */
static void mismatch(const char *why)
{
	sim.mismatches++;
	printf("%u: %s\n", sim.line, why);
}

/**
 * wire_mode - whether the ONU is a real one behind pon-olt
 *
 * Return: true after -S connected the control socket.
 */
static bool wire_mode(void)
{
	return sim.ctl >= 0;
}

/**
 * wire_now_ms - the clock of the wire mode
 *
 * Return: a monotonic time in milliseconds.
 */
static uint64_t wire_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/**
 * wire_line_read - read one line from the control socket
 * @line: the line without its newline, filled in
 * @size: the room in @line
 * @timeout_ms: how long to wait for it
 *
 * Return: 1 with a line, 0 after the timeout, -1 when the socket closed.
 */
static int wire_line_read(char *line, size_t size, int64_t timeout_ms)
{
	struct pollfd pfd = { .fd = sim.ctl, .events = POLLIN };
	uint64_t end = wire_now_ms() + (timeout_ms > 0 ? timeout_ms : 0);
	ssize_t got;
	char *eol;

	for (;;) {
		int64_t left;

		eol = memchr(sim.ctl_buf, '\n', sim.ctl_len);
		if (eol) {
			size_t n = eol - sim.ctl_buf;

			if (n >= size)
				n = size - 1;
			memcpy(line, sim.ctl_buf, n);
			line[n] = 0;
			sim.ctl_len -= eol + 1 - sim.ctl_buf;
			memmove(sim.ctl_buf, eol + 1, sim.ctl_len);
			return 1;
		}
		if (sim.ctl_len == sizeof(sim.ctl_buf))
			sim.ctl_len = 0;
		left = end - wire_now_ms();
		if (left <= 0 || poll(&pfd, 1, left) <= 0)
			return 0;
		got = read(sim.ctl, sim.ctl_buf + sim.ctl_len,
			   sizeof(sim.ctl_buf) - sim.ctl_len);
		if (got <= 0)
			return -1;
		sim.ctl_len += got;
	}
}

/**
 * wire_pdu_push - keep a PDU the ONU sent over the wire
 * @pdu: the PDU
 * @len: its length
 */
static void wire_pdu_push(const uint8_t *pdu, size_t len)
{
	struct sim_pdu *slot;

	if (len > OMCI_PDU_MAX)
		return;
	if (sim.tx_tail - sim.tx_head >= SIM_TX_MAX)
		sim.tx_head++;
	slot = &sim.tx[sim.tx_tail++ % SIM_TX_MAX];
	memcpy(slot->data, pdu, len);
	slot->len = len;
}

/**
 * wire_event - take an event line of pon-olt
 * @line: the line
 *
 * An OMCI PDU of the ONU goes into the ring, its activation step is kept.
 * Events of other ONUs are dropped.
 *
 * Return: true for an event, false for any other line.
 */
static bool wire_event(const char *line)
{
	char kind[SIM_WORD_MAX], sn[SIM_WORD_MAX], step[SIM_WORD_MAX];
	uint8_t data[OMCI_PDU_MAX], care[OMCI_PDU_MAX];
	int used = 0, len;

	if (sscanf(line, "%31s %31s %n", kind, sn, &used) < 2)
		return false;
	if (!strcmp(kind, "omci")) {
		if (!strcmp(sn, sim.serial)) {
			len = hex_decode(line + used, data, care, sizeof(data));
			if (len > 0)
				wire_pdu_push(data, len);
		}
		return true;
	}
	if (!strcmp(kind, "onu")) {
		if (!strcmp(sn, sim.serial) &&
		    sscanf(line + used, "%31s", step) == 1)
			snprintf(sim.onu_step, sizeof(sim.onu_step), "%s", step);
		return true;
	}
	return !strcmp(kind, "gem");
}

/**
 * wire_command - run one command of pon-olt
 * @text: the command line without its newline
 * @reply: filled with the status lines of a status command, or with the
 *	   error line of a refused command; NULL for neither
 * @size: the room in @reply
 *
 * The events that arrive before the answer are taken as they come.
 *
 * Return: 0 on "ok", -1 on "err", a closed socket or the timeout.
 */
static int wire_command(const char *text, char *reply, size_t size)
{
	uint64_t end = wire_now_ms() + sim.timeout_ms;
	char line[SIM_LINE_MAX];
	size_t len = strlen(text), used = 0;

	if (reply && size)
		reply[0] = 0;
	if (write(sim.ctl, text, len) != (ssize_t)len ||
	    write(sim.ctl, "\n", 1) != 1)
		return -1;
	for (;;) {
		int64_t left = end - wire_now_ms();

		if (left <= 0 || wire_line_read(line, sizeof(line), left) <= 0)
			return -1;
		if (wire_event(line))
			continue;
		if (!strcmp(line, "ok"))
			return 0;
		if (!strncmp(line, "err", 3)) {
			if (reply)
				snprintf(reply, size, "%s", line);
			return -1;
		}
		if (reply && !strncmp(line, "status ", 7) && used + 1 < size) {
			used += snprintf(reply + used, size - used, "%s\n",
					 line + 7);
			if (used >= size)
				used = size - 1;
		}
	}
}

/**
 * wire_drain - take the events of pon-olt for a while
 * @ms: how long
 */
static void wire_drain(unsigned int ms)
{
	uint64_t end = wire_now_ms() + ms;
	char line[SIM_LINE_MAX];
	int64_t left;

	while ((left = end - wire_now_ms()) > 0) {
		if (wire_line_read(line, sizeof(line), left) <= 0)
			return;
		wire_event(line);
	}
}

/**
 * wire_wait_pdu - wait for a PDU of the ONU
 * @before: the ring index when the wait started
 * @response: wait for a PDU that is no notification
 *
 * Return: true when such a PDU arrived within the timeout.
 */
static bool wire_wait_pdu(unsigned int before, bool response)
{
	uint64_t end = wire_now_ms() + sim.timeout_ms;
	char line[SIM_LINE_MAX];
	unsigned int i;

	for (;;) {
		int64_t left;

		for (i = before; i != sim.tx_tail; i++)
			if (!response || !autonomous(&sim.tx[i % SIM_TX_MAX]))
				return true;
		left = end - wire_now_ms();
		if (left <= 0 || wire_line_read(line, sizeof(line), left) <= 0)
			return false;
		wire_event(line);
	}
}

/**
 * wire_deliver - send a request to the ONU over the wire
 * @pdu: the request
 * @len: its length
 * @before: the ring index before the request
 * @ar: the request asks for a response, which is waited for
 */
static void wire_deliver(const uint8_t *pdu, size_t len, unsigned int before,
			 bool ar)
{
	char hex[2 * OMCI_PDU_MAX + 1], text[2 * OMCI_PDU_MAX + 64];
	char reply[SIM_LINE_MAX];
	size_t i;

	for (i = 0; i < len; i++)
		snprintf(hex + 2 * i, 3, "%02x", pdu[i]);
	snprintf(text, sizeof(text), "omci %s %s", sim.serial, hex);
	if (wire_command(text, reply, sizeof(reply))) {
		mismatch(reply[0] ? reply : "the OLT did not take the PDU");
		return;
	}
	if (ar)
		wire_wait_pdu(before, true);
}

/**
 * wire_open - connect to pon-olt and learn the step of the ONU
 * @path: the control socket
 *
 * Return: 0, or -1 with errno set.
 */
static int wire_open(const char *path)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char reply[SIM_LINE_MAX], sn[SIM_WORD_MAX], step[SIM_WORD_MAX];
	char *p, *next;

	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
	sim.ctl = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (sim.ctl < 0)
		return -1;
	if (connect(sim.ctl, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    wire_command("watch", NULL, 0) ||
	    wire_command("status", reply, sizeof(reply))) {
		close(sim.ctl);
		sim.ctl = -1;
		return -1;
	}
	for (p = reply; p && *p; p = next) {
		next = strchr(p, '\n');
		if (next)
			*next++ = 0;
		if (sscanf(p, "onu %31s %31s", sn, step) == 2 &&
		    !strcmp(sn, sim.serial))
			snprintf(sim.onu_step, sizeof(sim.onu_step), "%s", step);
	}
	return 0;
}

/**
 * tx_next - take the next PDU of the ring that is no notification
 *
 * Each notification skipped on the way is counted. In wire mode an empty
 * ring waits for the ONU first.
 *
 * Return: the PDU, or NULL when the ring holds none.
 */
static struct sim_pdu *tx_next(void)
{
	if (wire_mode() && sim.tx_head == sim.tx_tail)
		wire_wait_pdu(sim.tx_head, true);
	while (sim.tx_head != sim.tx_tail) {
		struct sim_pdu *slot = &sim.tx[sim.tx_head++ % SIM_TX_MAX];

		if (!autonomous(slot))
			return slot;
		sim.autonomous++;
	}
	return NULL;
}

/**
 * deliver - hand a request to the ONU and keep the result of its answer
 * @pdu: the request
 * @len: its length
 *
 * In-process the core answers before this returns. Over the wire the
 * response is waited for, and the last PDU that is no notification is the
 * response, since a notification can follow it.
 */
static void deliver(const uint8_t *pdu, size_t len)
{
	struct omci_frame frame;
	struct sim_pdu *slot = NULL;
	unsigned int before = sim.tx_tail, i;
	bool parsed = !omci_frame_parse(pdu, len, &frame);

	if (wire_mode())
		wire_deliver(pdu, len, before, parsed && frame.ar);
	else
		omci_rx(&omcid.omci, pdu, len);
	sim.commands++;
	sim.last_result_set = false;
	if (!parsed || !frame.ar || sim.tx_tail == before)
		return;
	if (!wire_mode()) {
		slot = &sim.tx[(sim.tx_tail - 1) % SIM_TX_MAX];
	} else {
		for (i = sim.tx_tail; i != before; i--) {
			if (autonomous(&sim.tx[(i - 1) % SIM_TX_MAX]))
				continue;
			slot = &sim.tx[(i - 1) % SIM_TX_MAX];
			break;
		}
		if (!slot)
			return;
	}
	sim.last_slot = slot;
	sim.last_result = slot->data[frame.extended ? OMCI_EXTENDED_HEADER :
						      OMCI_BASELINE_HEADER];
	sim.last_result_set = true;
}

/**
 * tci_next - the next TCI, from 1 to 0x7fff
 *
 * Return: the TCI.
 */
static uint16_t tci_next(void)
{
	sim.tci = sim.tci >= 0x7fff ? 1 : sim.tci + 1;
	return sim.tci;
}

/**
 * request - build a baseline request and deliver it
 * @mt: the message type
 * @class_id: the class
 * @instance: the instance
 * @contents: the message contents, or NULL
 * @len: the length of @contents
 * @ar: set the AR bit
 */
static void request(uint8_t mt, uint16_t class_id, uint16_t instance,
		    const uint8_t *contents, size_t len, bool ar)
{
	struct omci_msg msg;

	omci_msg_init(&msg, false, tci_next(), mt | (ar ? OMCI_MT_AR : 0),
		      class_id, instance);
	if (contents && len)
		omci_msg_put(&msg, contents, len);
	omci_msg_finish(&msg);
	deliver(msg.buf, msg.len);
}

/**
 * last_contents - the contents of the last PDU the ONU sent
 *
 * Return: the bytes after the baseline header.
 */
static const uint8_t *last_contents(void)
{
	const struct sim_pdu *slot = sim.last_slot;

	if (!slot)
		slot = &sim.tx[(sim.tx_tail - 1) % SIM_TX_MAX];

	return slot->data + OMCI_BASELINE_HEADER;
}

/**
 * cmd_rx - deliver a request written in hex
 * @arg: the PDU
 */
static void cmd_rx(const char *arg)
{
	uint8_t data[OMCI_PDU_MAX], care[OMCI_PDU_MAX];
	int len = hex_decode(arg, data, care, sizeof(data));

	if (len <= 0) {
		mismatch("bad rx line");
		return;
	}
	deliver(data, len);
}

/**
 * bytes_match - compare bytes where the script cares
 * @got: the bytes the ONU sent
 * @data: the bytes the script expects
 * @care: 1 for each byte to compare
 * @len: the number of bytes
 *
 * Return: true when every byte to compare is equal.
 */
static bool bytes_match(const uint8_t *got, const uint8_t *data,
			const uint8_t *care, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		if (care[i] && got[i] != data[i])
			return false;
	}
	return true;
}

/**
 * pdu_compare - compare a PDU with the one the script expects
 * @got: the PDU the ONU sent
 * @data: the bytes the script expects
 * @care: 1 for each byte to compare
 * @len: the expected length
 * @why: the reason printed on a mismatch
 */
static void pdu_compare(const struct sim_pdu *got, const uint8_t *data,
			const uint8_t *care, size_t len, const char *why)
{
	if (len == got->len && bytes_match(got->data, data, care, len))
		return;
	mismatch(why);
	hex_print("want", data, len);
	hex_print("got ", got->data, got->len);
}

/**
 * cmd_tx - compare the next response of the ONU
 * @arg: the expected PDU in hex
 *
 * An expected notification is skipped, since notifications are compared
 * with the notify command.
 */
static void cmd_tx(const char *arg)
{
	uint8_t data[OMCI_PDU_MAX], care[OMCI_PDU_MAX];
	int len = hex_decode(arg, data, care, sizeof(data));
	struct sim_pdu want = { .len = len > 0 ? len : 0 };
	struct sim_pdu *got;

	if (len <= 0) {
		mismatch("bad tx line");
		return;
	}
	memcpy(want.data, data, len);
	if (autonomous(&want)) {
		sim.autonomous++;
		return;
	}
	got = tx_next();
	if (!got) {
		mismatch("the ONU sent nothing");
		hex_print("want", data, len);
		return;
	}
	pdu_compare(got, data, care, len, "the ONU answered differently");
}

/**
 * cmd_notify - compare the next PDU of the ring with a notification
 * @arg: the expected PDU in hex
 */
static void cmd_notify(const char *arg)
{
	uint8_t data[OMCI_PDU_MAX], care[OMCI_PDU_MAX];
	int len = hex_decode(arg, data, care, sizeof(data));
	struct sim_pdu *got;

	if (len <= 0) {
		mismatch("bad notify line");
		return;
	}
	if (wire_mode() && sim.tx_head == sim.tx_tail)
		wire_wait_pdu(sim.tx_head, false);
	if (sim.tx_head == sim.tx_tail) {
		mismatch("the ONU sent nothing");
		hex_print("want", data, len);
		return;
	}
	got = &sim.tx[sim.tx_head % SIM_TX_MAX];
	if (!autonomous(got)) {
		mismatch("the next frame is not a notification");
		hex_print("want", data, len);
		hex_print("got ", got->data, got->len);
		return;
	}
	sim.tx_head++;
	pdu_compare(got, data, care, len, "the ONU notified differently");
}

static bool optics_value(const char **pos, bool *known, long *out)
{
	const char *text = *pos + strspn(*pos, " ");
	char *end;

	*known = strncmp(text, "- ", 2) && strcmp(text, "-");
	*out = 0;
	if (!*known) {
		*pos = text + 1;
		return true;
	}
	*out = strtol(text, &end, 10);
	*pos = end;
	return end != text;
}

/**
 * cmd_optics - set what the optical module reads
 * @arg: "off", or the temperature in thousandths of a degree Celsius, the
 *	 voltage in mV, the bias in mA, the transmit and the received power
 *	 in uW, each of them "-" when the module cannot read it
 */
static void cmd_optics(const char *arg)
{
	struct optics *optics = &sim.optics;
	long temperature, voltage, bias, tx, rx;

	if (wire_mode()) {
		mismatch("optics is not a wire mode command");
		return;
	}
	memset(optics, 0, sizeof(*optics));
	if (!strcmp(arg, "off"))
		return;
	if (!optics_value(&arg, &optics->temperature_known, &temperature) ||
	    !optics_value(&arg, &optics->voltage_known, &voltage) ||
	    !optics_value(&arg, &optics->bias_known, &bias) ||
	    !optics_value(&arg, &optics->tx_known, &tx) ||
	    !optics_value(&arg, &optics->rx_known, &rx)) {
		mismatch("expected: optics off or optics MC MV MA TX_UW RX_UW");
		return;
	}
	optics->temperature_mc = temperature;
	optics->voltage_mv = voltage;
	optics->bias_ma = bias;
	optics->tx_uw = tx;
	optics->rx_uw = rx;
	optics->valid = true;
}

static void cmd_encrypted(const char *arg)
{
	unsigned int state;

	if (wire_mode()) {
		mismatch("encrypted is not a wire mode command");
		return;
	}
	sim.gem_encrypted_set = false;
	if (!strcmp(arg, "off"))
		return;
	if (sscanf(arg, "%u %u", &sim.gem_id, &state) != 2 || state > 1) {
		mismatch("expected: encrypted off or encrypted GEM 0|1");
		return;
	}
	sim.gem_encrypted = state;
	sim.gem_encrypted_set = true;
}

/**
 * cmd_link - report the link state of a subscriber port
 * @arg: the port from 1, then "down", or "up" with the configuration
 *	 indication of PPTP Ethernet UNI attribute 7
 */
static void cmd_link(const char *arg)
{
	unsigned int port, ind = 0;
	char state[SIM_WORD_MAX];

	if (wire_mode()) {
		mismatch("link is not a wire mode command");
		return;
	}
	if (sscanf(arg, "%u %31s %i", &port, state, &ind) < 2 || !port ||
	    (strcmp(state, "up") && strcmp(state, "down"))) {
		mismatch("expected: link PORT up [IND] or link PORT down");
		return;
	}
	omcid_uni_link_set(&omcid, seed_uni_instance(port - 1),
			   !strcmp(state, "up"), ind);
}

/**
 * cmd_alloc - make a later allocation fail
 * @arg: "fail N" for the Nth calloc() from now, or "fail 0" for none
 */
static void cmd_alloc(const char *arg)
{
	if (wire_mode()) {
		mismatch("alloc is not a wire mode command");
		return;
	}
	if (sscanf(arg, "fail %u", &sim.alloc_fail) != 1)
		mismatch("expected: alloc fail N");
}

/**
 * cmd_olt - run a command of pon-olt for the ONU
 * @arg: the command and its arguments after the serial number, for example
 *	 "deactivate", "disable", "enable", "reboot 0 0", "key",
 *	 "alloc add 1030"
 */
static void cmd_olt(const char *arg)
{
	char verb[SIM_WORD_MAX], text[SIM_LINE_MAX], reply[SIM_LINE_MAX];
	int used = 0;

	if (!wire_mode()) {
		mismatch("olt is a wire mode command");
		return;
	}
	if (sscanf(arg, "%31s %n", verb, &used) < 1) {
		mismatch("expected: olt COMMAND ...");
		return;
	}
	snprintf(text, sizeof(text), "%s %s %s", verb, sim.serial, arg + used);
	if (wire_command(text, reply, sizeof(reply)))
		mismatch(reply[0] ? reply : "the OLT refused the command");
}

/**
 * expect_onu - wait for an activation step of the ONU
 * @step: the step pon-olt reports: ranging, registration, operating, keyed
 */
static void expect_onu(const char *step)
{
	uint64_t end = wire_now_ms() + sim.timeout_ms;
	char line[SIM_LINE_MAX], why[96];
	int64_t left;

	if (!wire_mode()) {
		mismatch("expect onu is a wire mode command");
		return;
	}
	while (strcmp(sim.onu_step, step)) {
		left = end - wire_now_ms();
		if (left <= 0 || wire_line_read(line, sizeof(line), left) < 0) {
			snprintf(why, sizeof(why), "ONU step %s, expected %s",
				 sim.onu_step, step);
			mismatch(why);
			return;
		}
		wire_event(line);
	}
}

/**
 * cmd_mib_upload - run a MIB upload and every MIB upload next
 */
static void cmd_mib_upload(void)
{
	unsigned int segments, i;

	request(OMCI_MT_MIB_UPLOAD, ME_CLASS_ONU_DATA, 0, NULL, 0, true);
	segments = omci_get_u16(last_contents());
	for (i = 0; i < segments; i++) {
		uint8_t seq[2];

		omci_set_u16(seq, i);
		request(OMCI_MT_MIB_UPLOAD_NEXT, ME_CLASS_ONU_DATA, 0, seq,
			sizeof(seq), true);
	}
	printf("%u: MIB upload, %u segments\n", sim.line, segments);
	sim.tx_head = sim.tx_tail;
}

/**
 * cmd_frame - send a request built from a script line
 * @mt: the message type
 * @arg: the class, the instance, with @with_mask an attribute mask, then
 *	 the attribute bytes in hex
 * @with_mask: the line carries an attribute mask
 */
static void cmd_frame(uint8_t mt, const char *arg, bool with_mask)
{
	uint8_t data[OMCI_PDU_MAX], care[OMCI_PDU_MAX];
	unsigned int class_id;
	int instance, mask;
	uint8_t body[OMCI_PDU_MAX];
	size_t len = 0;
	int used = 0, got;

	got = sscanf(arg, "%u %i %n", &class_id, &instance, &used);
	if (got < 2) {
		mismatch("expected: CLASS INSTANCE ...");
		return;
	}
	arg += used;
	if (with_mask) {
		if (sscanf(arg, "%i %n", &mask, &used) < 1) {
			mismatch("expected an attribute mask");
			return;
		}
		omci_set_u16(body, mask);
		len = 2;
		arg += used;
	}
	got = hex_decode(arg, data, care, sizeof(data) - len);
	if (got < 0) {
		mismatch("bad attribute bytes");
		return;
	}
	memcpy(body + len, data, got);
	len += got;
	request(mt, class_id, instance, body, len, true);
	sim.tx_head = sim.tx_tail;
}

/**
 * expect_result - check the result byte of the last response
 * @result: the expected result
 */
static void expect_result(unsigned int result)
{
	char why[64];

	if (!sim.last_result_set) {
		mismatch("no response to check");
		return;
	}
	if (sim.last_result == result)
		return;

	snprintf(why, sizeof(why), "result %u, expected %u", sim.last_result,
		 result);
	mismatch(why);
}

/**
 * expect_attr - check the attribute bytes of the last response
 * @arg: the expected bytes in hex, from the first attribute of a Get
 *	 response
 */
static void expect_attr(const char *arg)
{
	uint8_t data[OMCI_BASELINE_CONTENTS], care[OMCI_BASELINE_CONTENTS];
	int len = hex_decode(arg, data, care, sizeof(data) - SIM_ATTR_OFFSET);
	const uint8_t *got;

	if (len <= 0) {
		mismatch("bad attribute bytes");
		return;
	}
	if (!sim.last_result_set) {
		mismatch("no response to check");
		return;
	}
	got = last_contents() + SIM_ATTR_OFFSET;
	if (bytes_match(got, data, care, len))
		return;
	mismatch("the attributes differ");
	hex_print("want", data, len);
	hex_print("got ", got, len);
}

/**
 * cmd_expect - check the last response
 * @arg: "result N" or "attr HEX"
 */
static void cmd_expect(const char *arg)
{
	unsigned int value;

	if (sscanf(arg, "result %u", &value) == 1)
		expect_result(value);
	else if (!strncmp(arg, "attr ", 5))
		expect_attr(arg + 5);
	else if (!strncmp(arg, "onu ", 4))
		expect_onu(arg + 4);
	else
		mismatch("expected: expect result N, expect attr HEX or expect onu STEP");
}

/**
 * download_path - the path of the file a download command names
 * @path: the path, filled in
 * @size: the room in @path
 * @name: the name in the command
 *
 * A relative name is taken from the directory of the script, so a script
 * can download a file beside it.
 */
static void download_path(char *path, size_t size, const char *name)
{
	const char *slash = sim.script ? strrchr(sim.script, '/') : NULL;

	if (name[0] == '/' || !slash) {
		snprintf(path, size, "%s", name);
		return;
	}
	snprintf(path, size, "%.*s/%s", (int)(slash - sim.script), sim.script,
		 name);
}

/**
 * cmd_download - download a file as a software image
 * @arg: the image instance, the file, then optionally the window size and
 *       the version the check of the image reports
 *
 * Runs start, the sections window by window and end software download.
 * When the core waits for the check of the image, the check succeeds and
 * end software download is sent again.
 */
static void cmd_download(const char *arg)
{
	unsigned int instance, window = SIM_WINDOW_DEFAULT, sections, i;
	uint8_t start[6], section[1 + SIM_SECTION], end[9];
	char name[512], path[1024], version[32] = "";
	uint8_t *image;
	long size;
	uint32_t crc;
	FILE *file;

	if (wire_mode()) {
		mismatch("download is not a wire mode command");
		return;
	}
	if (sscanf(arg, "%u %511s %u %31s", &instance, name, &window,
		   version) < 2 || !window || window > 256) {
		mismatch("expected: download INSTANCE FILE [WINDOW [VERSION]]");
		return;
	}
	download_path(path, sizeof(path), name);
	file = fopen(path, "rb");
	if (!file || fseek(file, 0, SEEK_END) || (size = ftell(file)) <= 0 ||
	    fseek(file, 0, SEEK_SET)) {
		mismatch("cannot read the image");
		if (file)
			fclose(file);
		return;
	}
	image = malloc(size);
	if (!image || fread(image, 1, size, file) != (size_t)size) {
		mismatch("cannot read the image");
		free(image);
		fclose(file);
		return;
	}
	fclose(file);

	start[0] = window - 1;
	omci_set_u32(start + 1, size);
	start[5] = 1;
	request(OMCI_MT_START_SW_DOWNLOAD, ME_CLASS_SOFTWARE_IMAGE, instance,
		start, sizeof(start), true);
	if (!sim.last_result_set || sim.last_result) {
		mismatch("start software download refused");
		free(image);
		return;
	}
	window = last_contents()[1] + 1;
	sections = (size + SIM_SECTION - 1) / SIM_SECTION;
	for (i = 0; i < sections; i++) {
		size_t off = (size_t)i * SIM_SECTION;
		size_t chunk = size - off < SIM_SECTION ? size - off :
							  SIM_SECTION;
		bool last = (i % window) == window - 1 || i == sections - 1;

		memset(section, 0, sizeof(section));
		section[0] = i % window;
		memcpy(section + 1, image + off, chunk);
		request(OMCI_MT_DOWNLOAD_SECTION, ME_CLASS_SOFTWARE_IMAGE,
			instance, section, sizeof(section), last);
		if (last && (!sim.last_result_set || sim.last_result)) {
			mismatch("a download window was refused");
			free(image);
			return;
		}
	}
	crc = omci_crc32(SWDL_CRC_INIT, image, size) ^ 0xffffffffu;
	free(image);
	memset(end, 0, sizeof(end));
	omci_set_u32(end, crc);
	omci_set_u32(end + 4, size);
	request(OMCI_MT_END_SW_DOWNLOAD, ME_CLASS_SOFTWARE_IMAGE, instance, end,
		sizeof(end), true);
	if (sim.last_result_set && sim.last_result == OMCI_RESULT_DEVICE_BUSY &&
	    sim.verify_pending) {
		omci_swdl_verified(&omcid.omci, sim.verify_pending, true,
				   version[0] ? version : NULL);
		sim.verify_pending = 0;
		request(OMCI_MT_END_SW_DOWNLOAD, ME_CLASS_SOFTWARE_IMAGE,
			instance, end, sizeof(end), true);
	}
	printf("%u: download of %ld bytes in %u sections, end result %u\n",
	       sim.line, size, sections, sim.last_result);
	sim.tx_head = sim.tx_tail;
}

/**
 * cmd_wait - advance the clock in steps of at most one second
 * @arg: the milliseconds to wait
 *
 * The timers of the core run after each step.
 */
static void cmd_wait(const char *arg)
{
	unsigned long ms = strtoul(arg, NULL, 0);

	if (wire_mode()) {
		wire_drain(ms);
		return;
	}
	while (ms) {
		unsigned long step = ms > 1000 ? 1000 : ms;

		sim.now += step;
		ms -= step;
		omci_poll(&omcid.omci);
	}
}

/**
 * line_run - run one line of the script
 * @line: the line; an empty line or one that starts with '#' does nothing
 */
static void line_run(char *line)
{
	char *arg;

	line[strcspn(line, "\r\n")] = 0;
	while (isspace((unsigned char)*line))
		line++;
	if (!*line || *line == '#')
		return;
	arg = line + strcspn(line, " \t");
	if (*arg)
		*arg++ = 0;
	if (!strcmp(line, "rx"))
		cmd_rx(arg);
	else if (!strcmp(line, "tx"))
		cmd_tx(arg);
	else if (!strcmp(line, "notify"))
		cmd_notify(arg);
	else if (!strcmp(line, "mib_reset"))
		cmd_frame(OMCI_MT_MIB_RESET, "2 0", false);
	else if (!strcmp(line, "mib_upload"))
		cmd_mib_upload();
	else if (!strcmp(line, "create"))
		cmd_frame(OMCI_MT_CREATE, arg, false);
	else if (!strcmp(line, "delete"))
		cmd_frame(OMCI_MT_DELETE, arg, false);
	else if (!strcmp(line, "set"))
		cmd_frame(OMCI_MT_SET, arg, true);
	else if (!strcmp(line, "get"))
		cmd_frame(OMCI_MT_GET, arg, true);
	else if (!strcmp(line, "test"))
		cmd_frame(OMCI_MT_TEST, arg, false);
	else if (!strcmp(line, "expect"))
		cmd_expect(arg);
	else if (!strcmp(line, "download"))
		cmd_download(arg);
	else if (!strcmp(line, "wait"))
		cmd_wait(arg);
	else if (!strcmp(line, "optics"))
		cmd_optics(arg);
	else if (!strcmp(line, "encrypted"))
		cmd_encrypted(arg);
	else if (!strcmp(line, "link"))
		cmd_link(arg);
	else if (!strcmp(line, "alloc"))
		cmd_alloc(arg);
	else if (!strcmp(line, "olt"))
		cmd_olt(arg);
	else
		mismatch("unknown command");
}

/**
 * usage - print the command line of olt-sim
 * @prog: the name of the program
 */
static void usage(const char *prog)
{
	fprintf(stderr,
		"usage: %s [-t tconts] [-g gems] [-m mode] [-U unis] [-r]\n"
		"       %*s script\n"
		"       %s -S socket -u serial [-T timeout-ms] [-r] script\n"
		"  -U  the number of subscriber ports, 0 for a VEIP only\n"
		"  -S  the control socket of pon-olt: the script drives the ONU\n"
		"      with that serial number over the wire instead of the core\n"
		"      in this process\n"
		"  -r  a MIB reset before the script\n",
		prog, (int)strlen(prog), "", prog);
}

/**
 * main - run a script against the core
 * @argc: the argument count
 * @argv: the options and the script, or "-" for stdin
 *
 * Return: 0 when every expectation held, 1 after a mismatch, 2 for a bad
 * command line, a script that cannot be opened or a core that did not
 * start.
 */
int main(int argc, char **argv)
{
	char line[SIM_LINE_MAX];
	const char *sock = NULL;
	bool reset = false;
	FILE *file;
	int opt;

	sim.ctl = -1;
	sim.timeout_ms = SIM_TIMEOUT_DEFAULT;
	while ((opt = getopt(argc, argv, "t:g:m:U:S:u:T:r")) != -1) {
		switch (opt) {
		case 't':
			sim_caps.max_tconts = strtoul(optarg, NULL, 0);
			break;
		case 'g':
			sim_caps.max_gems = strtoul(optarg, NULL, 0);
			break;
		case 'm':
			sim_caps.mode = strtoul(optarg, NULL, 0);
			break;
		case 'U':
			sim_unis = strtoul(optarg, NULL, 0);
			break;
		case 'S':
			sock = optarg;
			break;
		case 'u':
			sim.serial = optarg;
			break;
		case 'T':
			sim.timeout_ms = strtoul(optarg, NULL, 0);
			break;
		case 'r':
			reset = true;
			break;
		default:
			usage(argv[0]);
			return 2;
		}
	}
	if (optind != argc - 1 || (sock && !sim.serial) ||
	    sim_unis > OMCID_UNI_MAX) {
		usage(argv[0]);
		return 2;
	}
	sim.script = argv[optind];
	file = strcmp(argv[optind], "-") ? fopen(argv[optind], "r") : stdin;
	if (!file) {
		fprintf(stderr, "%s: %s\n", argv[optind], strerror(errno));
		return 2;
	}

	if (sock) {
		if (wire_open(sock)) {
			fprintf(stderr, "%s: %s\n", sock, strerror(errno));
			return 2;
		}
	} else {
		sim.now = 1000000;
		omcid.started = sim.now;
		sim_config(&omcid.cfg);
		omcid.sysfs_net = SIM_SYSFS_NET;
		if (omci_init(&omcid.omci, &sim_ops, &omcid))
			return 2;
		omcid_hooks_register(&omcid);
		omcid.omcc_open = true;
		omci_omcc_set(&omcid.omci, true);
	}
	if (reset) {
		snprintf(line, sizeof(line), "mib_reset");
		line_run(line);
		sim.tx_head = sim.tx_tail;
	}

	while (fgets(line, sizeof(line), file)) {
		sim.line++;
		line_run(line);
	}
	if (file != stdin)
		fclose(file);
	printf(
	       "olt-sim: %u requests, %u mismatches, %u autonomous frames not compared, %u MIB changes, %u MIB resets\n",
	       sim.commands, sim.mismatches, sim.autonomous, sim.mib_changes,
	       sim.mib_resets);
	if (wire_mode())
		close(sim.ctl);
	else
		omci_free(&omcid.omci);
	free(sim.image);
	return sim.mismatches ? 1 : 0;
}
