// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <libubox/ulog.h>
#include <libubox/usock.h>
#include <libubox/utils.h>

#include "olt.h"

#define CONTROL_LINE_MAX	(2 * OLT_OMCI_PDU_MAX + 64)
#define CONTROL_ARGS_MAX	8
#define SERIAL_TEXT_LEN		12
#define SERIAL_HEX_LEN		16

struct olt_client {
	struct list_head list;
	struct uloop_fd ufd;
	char buf[CONTROL_LINE_MAX];
	size_t len;
	bool watch;
};

static void client_send(struct olt_client *client, const char *text)
{
	ssize_t sent;

	sent = send(client->ufd.fd, text, strlen(text),
		    MSG_DONTWAIT | MSG_NOSIGNAL);
	if (sent < 0)
		olt.dropped++;
}

static void client_printf(struct olt_client *client, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));

static void client_printf(struct olt_client *client, const char *fmt, ...)
{
	char text[CONTROL_LINE_MAX];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	client_send(client, text);
}

static void client_close(struct olt_client *client)
{
	uloop_fd_delete(&client->ufd);
	close(client->ufd.fd);
	list_del(&client->list);
	free(client);
}

static int hex_nibble(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static int hex_decode(const char *text, uint8_t *out, size_t max)
{
	size_t len = strlen(text), i;
	int high, low;

	if (len % 2 || len / 2 > max)
		return -1;
	for (i = 0; i < len / 2; i++) {
		high = hex_nibble(text[2 * i]);
		low = hex_nibble(text[2 * i + 1]);
		if (high < 0 || low < 0)
			return -1;
		out[i] = (high << 4) | low;
	}

	return len / 2;
}

static void hex_encode(const uint8_t *data, size_t len, char *text)
{
	static const char digits[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < len; i++) {
		text[2 * i] = digits[data[i] >> 4];
		text[2 * i + 1] = digits[data[i] & 0xf];
	}
	text[2 * len] = 0;
}

static bool vendor_char(int c)
{
	return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static struct olt_onu *onu_arg(struct olt_client *client, const char *text)
{
	uint8_t sn[PLOAM_SN_LEN];
	struct olt_onu *onu;

	if (olt_serial_parse(text, sn)) {
		client_send(client, "err bad serial number\n");
		return NULL;
	}
	onu = olt_onu_by_sn(sn);
	if (!onu)
		client_send(client, "err unknown ONU\n");

	return onu;
}

static void reply_err(struct olt_client *client, int err)
{
	if (err)
		client_printf(client, "err %s\n", strerror(-err));
	else
		client_send(client, "ok\n");
}

static void cmd_status(struct olt_client *client)
{
	struct olt_wire *wire;
	struct olt_onu *onu;
	unsigned int i, j;
	char sn[32];

	list_for_each_entry(wire, &olt.wires, list)
		client_printf(client, "status wire %s %d\n", wire->name,
			      wire->ifindex);
	for (i = 0; i < ARRAY_SIZE(olt.onus); i++) {
		onu = &olt.onus[i];
		if (onu->step == OLT_ONU_NONE)
			continue;
		olt_serial_format(onu->sn, sn, sizeof(sn));
		client_printf(client, "status onu %s %s %u %s acks %u errors %u activations %u gems",
			      sn, olt_onu_step_name(onu->step), onu->onu_id,
			      onu->wire ? onu->wire->name : "-", onu->acks,
			      onu->ack_errors, onu->activations);
		for (j = 0; j < onu->gem_count; j++)
			client_printf(client, " %u", onu->gems[j]);
		client_send(client, "\n");
	}
	client_printf(client, "status counters omci-up %u omci-down %u gem-up %u gem-down %u dropped %u grant %s keys %s\n",
		      olt.omci_up, olt.omci_down, olt.gem_up, olt.gem_down,
		      olt.dropped, olt.grant ? "on" : "off",
		      olt.keys ? "on" : "off");
	client_send(client, "ok\n");
}

static void cmd_omci(struct olt_client *client, int argc, char **argv)
{
	uint8_t pdu[OLT_OMCI_PDU_MAX];
	struct olt_onu *onu;
	int len;

	if (argc != 3) {
		client_send(client, "err usage: omci SERIAL HEX\n");
		return;
	}
	onu = onu_arg(client, argv[1]);
	if (!onu)
		return;
	len = hex_decode(argv[2], pdu, sizeof(pdu));
	if (len <= 0) {
		client_send(client, "err bad hex\n");
		return;
	}
	reply_err(client, olt_onu_omci(onu, pdu, len));
}

static void cmd_reboot(struct olt_client *client, int argc, char **argv)
{
	struct olt_onu *onu;

	if (argc != 4) {
		client_send(client, "err usage: reboot SERIAL DEPTH IMAGE\n");
		return;
	}
	onu = onu_arg(client, argv[1]);
	if (!onu)
		return;
	reply_err(client, olt_onu_reboot(onu, strtoul(argv[2], NULL, 0),
					 strtoul(argv[3], NULL, 0)));
}

static void cmd_alloc(struct olt_client *client, int argc, char **argv)
{
	struct olt_onu *onu;
	bool assign;

	if (argc != 4) {
		client_send(client, "err usage: alloc SERIAL add|del ID\n");
		return;
	}
	onu = onu_arg(client, argv[1]);
	if (!onu)
		return;
	if (!strcmp(argv[2], "add"))
		assign = true;
	else if (!strcmp(argv[2], "del"))
		assign = false;
	else {
		client_send(client, "err add or del\n");
		return;
	}
	reply_err(client, olt_onu_alloc(onu, strtoul(argv[3], NULL, 0),
					assign));
}

static void cmd_one_onu(struct olt_client *client, int argc, char **argv,
			int (*fn)(struct olt_onu *onu))
{
	struct olt_onu *onu;

	if (argc != 2) {
		client_printf(client, "err usage: %s SERIAL\n", argv[0]);
		return;
	}
	onu = onu_arg(client, argv[1]);
	if (!onu)
		return;
	reply_err(client, fn(onu));
}

static int disable_deny(struct olt_onu *onu)
{
	return olt_onu_disable(onu, true);
}

static int disable_allow(struct olt_onu *onu)
{
	return olt_onu_disable(onu, false);
}

static void cmd_grant(struct olt_client *client, int argc, char **argv)
{
	if (argc != 2 || (strcmp(argv[1], "on") && strcmp(argv[1], "off"))) {
		client_send(client, "err usage: grant on|off\n");
		return;
	}
	olt_onu_grant_set(!strcmp(argv[1], "on"));
	client_send(client, "ok\n");
}

static void line_run(struct olt_client *client, char *line)
{
	char *argv[CONTROL_ARGS_MAX];
	int argc = 0;
	char *token;

	for (token = strtok(line, " \t"); token && argc < CONTROL_ARGS_MAX;
	     token = strtok(NULL, " \t"))
		argv[argc++] = token;
	if (!argc)
		return;

	if (!strcmp(argv[0], "omci"))
		cmd_omci(client, argc, argv);
	else if (!strcmp(argv[0], "deactivate"))
		cmd_one_onu(client, argc, argv, olt_onu_deactivate);
	else if (!strcmp(argv[0], "disable"))
		cmd_one_onu(client, argc, argv, disable_deny);
	else if (!strcmp(argv[0], "enable"))
		cmd_one_onu(client, argc, argv, disable_allow);
	else if (!strcmp(argv[0], "key"))
		cmd_one_onu(client, argc, argv, olt_onu_key);
	else if (!strcmp(argv[0], "reboot"))
		cmd_reboot(client, argc, argv);
	else if (!strcmp(argv[0], "alloc"))
		cmd_alloc(client, argc, argv);
	else if (!strcmp(argv[0], "grant"))
		cmd_grant(client, argc, argv);
	else if (!strcmp(argv[0], "status"))
		cmd_status(client);
	else if (!strcmp(argv[0], "watch")) {
		client->watch = true;
		client_send(client, "ok\n");
	} else
		client_send(client, "err unknown command\n");
}

static void client_rx(struct uloop_fd *ufd, unsigned int events)
{
	struct olt_client *client = container_of(ufd, struct olt_client, ufd);
	ssize_t len;
	char *eol;

	len = recv(ufd->fd, client->buf + client->len,
		   sizeof(client->buf) - client->len - 1, MSG_DONTWAIT);
	if (len < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	if (len <= 0) {
		client_close(client);
		return;
	}
	client->len += len;
	client->buf[client->len] = 0;

	while ((eol = memchr(client->buf, '\n', client->len))) {
		*eol = 0;
		line_run(client, client->buf);
		client->len -= eol + 1 - client->buf;
		memmove(client->buf, eol + 1, client->len);
		client->buf[client->len] = 0;
	}
	if (client->len == sizeof(client->buf) - 1) {
		client_send(client, "err line too long\n");
		client->len = 0;
	}
}

static void server_accept(struct uloop_fd *ufd, unsigned int events)
{
	struct olt_client *client;
	int fd;

	for (;;) {
		fd = accept4(ufd->fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
		if (fd < 0)
			return;
		client = calloc(1, sizeof(*client));
		if (!client) {
			close(fd);
			return;
		}
		client->ufd.fd = fd;
		client->ufd.cb = client_rx;
		uloop_fd_add(&client->ufd, ULOOP_READ);
		list_add_tail(&client->list, &olt.clients);
	}
}

/**
 * olt_control_open - listen on the control socket
 * @path: the path of the unix socket, replaced when it exists
 *
 * Return: 0, or a negative errno.
 */
int olt_control_open(const char *path)
{
	int fd;

	unlink(path);
	fd = usock(USOCK_UNIX | USOCK_SERVER | USOCK_NONBLOCK, path, NULL);
	if (fd < 0)
		return -errno;
	olt.sock_path = path;
	olt.server.fd = fd;
	olt.server.cb = server_accept;
	uloop_fd_add(&olt.server, ULOOP_READ);
	OLT_INFO("control socket %s", path);

	return 0;
}

/**
 * olt_control_close - close the control socket and its clients
 */
void olt_control_close(void)
{
	struct olt_client *client, *next;

	list_for_each_entry_safe(client, next, &olt.clients, list)
		client_close(client);
	if (olt.server.registered) {
		uloop_fd_delete(&olt.server);
		close(olt.server.fd);
	}
	if (olt.sock_path)
		unlink(olt.sock_path);
}

/**
 * olt_control_event - send one event line to every watching client
 * @fmt: the line without its newline, printf style
 */
void olt_control_event(const char *fmt, ...)
{
	char text[CONTROL_LINE_MAX];
	struct olt_client *client;
	va_list ap;
	int len;

	va_start(ap, fmt);
	len = vsnprintf(text, sizeof(text) - 1, fmt, ap);
	va_end(ap);
	if (len < 0)
		return;
	if ((size_t)len > sizeof(text) - 2)
		len = sizeof(text) - 2;
	text[len] = '\n';
	text[len + 1] = 0;

	list_for_each_entry(client, &olt.clients, list)
		if (client->watch)
			client_send(client, text);
}

/**
 * olt_control_omci_up - report an OMCI PDU an ONU sent
 * @onu: the ONU
 * @pdu: the PDU without its integrity field
 * @len: its length
 *
 * Every watching client gets the line "omci SERIAL HEX".
 */
void olt_control_omci_up(struct olt_onu *onu, const uint8_t *pdu, size_t len)
{
	char hex[2 * OLT_OMCI_PDU_MAX + 1];
	char sn[32];

	if (len > OLT_OMCI_PDU_MAX) {
		olt.dropped++;
		return;
	}
	olt_serial_format(onu->sn, sn, sizeof(sn));
	hex_encode(pdu, len, hex);
	olt_control_event("omci %s %s", sn, hex);
}

/**
 * olt_serial_format - write a serial number as text
 * @sn: the eight bytes
 * @text: the buffer, at least 17 bytes
 * @size: its size
 *
 * Four vendor characters and eight hex digits when the vendor id is
 * upper case letters and digits, else sixteen hex digits, as pon-tool
 * prints a serial number.
 */
void olt_serial_format(const uint8_t *sn, char *text, size_t size)
{
	unsigned int i;

	for (i = 0; i < 4; i++)
		if (!vendor_char(sn[i]))
			break;
	if (i == 4)
		snprintf(text, size, "%c%c%c%c%02X%02X%02X%02X", sn[0], sn[1],
			 sn[2], sn[3], sn[4], sn[5], sn[6], sn[7]);
	else
		snprintf(text, size, "%02X%02X%02X%02X%02X%02X%02X%02X",
			 sn[0], sn[1], sn[2], sn[3], sn[4], sn[5], sn[6],
			 sn[7]);
}

/**
 * olt_serial_parse - read a serial number from text
 * @text: four vendor characters and eight hex digits, or sixteen hex digits
 * @sn: the eight bytes, written on success only
 *
 * Return: 0, or -1 for text of another shape.
 */
int olt_serial_parse(const char *text, uint8_t *sn)
{
	uint8_t bytes[PLOAM_SN_LEN];
	size_t len = strlen(text);
	unsigned int i;

	if (len == SERIAL_HEX_LEN) {
		if (hex_decode(text, bytes, sizeof(bytes)) != PLOAM_SN_LEN)
			return -1;
		memcpy(sn, bytes, PLOAM_SN_LEN);
		return 0;
	}
	if (len != SERIAL_TEXT_LEN)
		return -1;
	for (i = 0; i < 4; i++) {
		if (!vendor_char(text[i]))
			return -1;
		bytes[i] = text[i];
	}
	if (hex_decode(text + 4, bytes + 4, 4) != 4)
		return -1;
	memcpy(sn, bytes, PLOAM_SN_LEN);

	return 0;
}
