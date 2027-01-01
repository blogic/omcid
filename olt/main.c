// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libubox/ulog.h>

#include "olt.h"

struct olt olt = {
	.period_ms = OLT_PERIOD_MS_DEFAULT,
	.grant = true,
	.keys = true,
	.alloc_base = OLT_ALLOC_BASE_DEFAULT,
	.allocs = OLT_ALLOCS_DEFAULT,
};

static void usage(const char *prog)
{
	fprintf(stderr,
		"usage: %s [-s SOCKET] [-t TAP] [-a BASE] [-n COUNT] [-k on|off] [-p PERIOD_MS] [-g off] [-v] WIRE...\n"
		"  -s SOCKET  the control socket (%s)\n"
		"  -t TAP     create a TAP device as the uplink of the OLT\n"
		"  -a BASE    the first alloc-id assigned, BASE + COUNT x ONU-ID (%u)\n"
		"  -n COUNT   alloc-ids per ONU (%u)\n"
		"  -k on|off  one key exchange after the registration (on)\n"
		"  -p MS      the grant period (%u)\n"
		"  -g off     start without serial number grants\n"
		"  -v         log debug lines too\n",
		prog, OLT_SOCK_DEFAULT, OLT_ALLOC_BASE_DEFAULT,
		OLT_ALLOCS_DEFAULT, OLT_PERIOD_MS_DEFAULT);
}

static void sig_end(struct uloop_signal *sig)
{
	uloop_end();
}

static int on_off(const char *arg, bool *value)
{
	if (!strcmp(arg, "on"))
		*value = true;
	else if (!strcmp(arg, "off"))
		*value = false;
	else
		return -1;

	return 0;
}

/**
 * main - run the simulated OLT on the wires named
 * @argc: the argument count
 * @argv: the options and the wires
 *
 * Return: 0 after a signal ended the loop, 1 for a wire, socket or TAP that
 * could not be opened, 2 for a bad command line.
 */
int main(int argc, char **argv)
{
	struct uloop_signal sigterm = { .signo = SIGTERM, .cb = sig_end };
	struct uloop_signal sigint = { .signo = SIGINT, .cb = sig_end };
	const char *sock_path = OLT_SOCK_DEFAULT;
	const char *tap = NULL;
	int opt, i, err, verbose = 0;
	unsigned long value;

	while ((opt = getopt(argc, argv, "s:t:a:n:k:p:g:vh")) != -1) {
		switch (opt) {
		case 's':
			sock_path = optarg;
			break;
		case 't':
			tap = optarg;
			break;
		case 'a':
			value = strtoul(optarg, NULL, 0);
			if (value <= PLOAM_ALLOC_ID_SN_GRANT_2G5 ||
			    value > PLOAM_ALLOC_ID_MAX) {
				usage(argv[0]);
				return 2;
			}
			olt.alloc_base = value;
			break;
		case 'n':
			value = strtoul(optarg, NULL, 0);
			if (!value || value > OLT_ALLOCS_MAX) {
				usage(argv[0]);
				return 2;
			}
			olt.allocs = value;
			break;
		case 'k':
			if (on_off(optarg, &olt.keys)) {
				usage(argv[0]);
				return 2;
			}
			break;
		case 'p':
			value = strtoul(optarg, NULL, 0);
			if (!value || value > 60000) {
				usage(argv[0]);
				return 2;
			}
			olt.period_ms = value;
			break;
		case 'g':
			if (on_off(optarg, &olt.grant)) {
				usage(argv[0]);
				return 2;
			}
			break;
		case 'v':
			verbose = 1;
			break;
		default:
			usage(argv[0]);
			return 2;
		}
	}
	if (optind == argc) {
		usage(argv[0]);
		return 2;
	}

	ulog_open(ULOG_STDIO | ULOG_SYSLOG, LOG_DAEMON, "pon-olt");
	ulog_threshold(verbose ? LOG_DEBUG : LOG_INFO);
	INIT_LIST_HEAD(&olt.wires);
	INIT_LIST_HEAD(&olt.clients);
	if (uloop_init()) {
		OLT_ERR("uloop_init failed");
		return 1;
	}
	uloop_signal_add(&sigterm);
	uloop_signal_add(&sigint);

	for (i = optind; i < argc; i++) {
		err = olt_wire_open(argv[i]);
		if (err) {
			OLT_ERR("%s: %s", argv[i], strerror(-err));
			return 1;
		}
	}
	if (tap) {
		err = olt_relay_open(tap);
		if (err) {
			OLT_ERR("%s: %s", tap, strerror(-err));
			return 1;
		}
	}
	err = olt_control_open(sock_path);
	if (err) {
		OLT_ERR("%s: %s", sock_path, strerror(-err));
		return 1;
	}
	olt_onu_init();

	uloop_run();

	olt_control_close();
	olt_wire_close_all();
	uloop_done();

	return 0;
}
