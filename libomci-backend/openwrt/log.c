// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stdarg.h>
#include <stdio.h>

#include <libubox/ulog.h>

#include "internal.h"

#define OB_LOG_LINE_MAX	512

/**
 * ob_log - write one line to the log
 * @priority: a syslog priority, LOG_DEBUG to LOG_ERR
 * @fmt: printf format, without the newline
 */
void ob_log(int priority, const char *fmt, ...)
{
	char line[OB_LOG_LINE_MAX];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	ulog(priority, "%s\n", line);
}

/**
 * ob_log_threshold - drop what is less urgent than a priority
 * @priority: the least urgent syslog priority still logged
 */
void ob_log_threshold(int priority)
{
	ulog_threshold(priority);
}
