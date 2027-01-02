// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 John Crispin <john@phrozen.org>
//
// Runs one command on the control socket of pon-olt and prints the reply.
//
// usage: ucode olt.uc SOCKET COMMAND...
//
// Exit code: 0 for "ok", 1 for "err", 2 without a complete reply. The
// variable TIME_SCALE multiplies the deadline of 2 seconds.
'use strict';

import * as socket from 'socket';

const TIMEOUT_MS = 2000;
const reply_end = /(^|\n)(ok|err [^\n]*)\n$/;

function monotonic_ms() {
	let now = clock(true);

	return now[0] * 1000 + now[1] / 1000000;
}

function reply_read(conn, end) {
	let data = "";

	while (!match(data, reply_end)) {
		let left = end - monotonic_ms();

		if (left <= 0)
			break;

		let ready = socket.poll(left, [conn, socket.POLLIN]);

		if (!ready?.[0]?.[1])
			break;

		let chunk = conn.recv(65536);

		if (!length(chunk))
			break;
		data += chunk;
	}

	return data;
}

let path = shift(ARGV);
let scale = int(getenv("TIME_SCALE") ?? 1);

if (!path || !length(ARGV)) {
	warn("usage: olt.uc SOCKET COMMAND...\n");
	exit(2);
}

let conn = socket.connect({ path });

if (!conn) {
	warn(`${path}: ${socket.error()}\n`);
	exit(2);
}

conn.send(join(" ", ARGV) + "\n");

let reply = reply_read(conn, monotonic_ms() + TIMEOUT_MS * scale);
let status = match(reply, reply_end);

conn.close();
print(reply);

if (!status) {
	warn("no complete reply\n");
	exit(2);
}
exit(status[2] == "ok" ? 0 : 1);
