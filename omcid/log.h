/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef OMCID_LOG_H
#define OMCID_LOG_H

#include <syslog.h>

#include <libomci-backend/backend.h>

#define LOG_D(fmt, ...)	ob_log(LOG_DEBUG, fmt, ##__VA_ARGS__)
#define LOG_I(fmt, ...)	ob_log(LOG_INFO, fmt, ##__VA_ARGS__)
#define LOG_N(fmt, ...)	ob_log(LOG_NOTICE, fmt, ##__VA_ARGS__)
#define LOG_W(fmt, ...)	ob_log(LOG_WARNING, fmt, ##__VA_ARGS__)
#define LOG_E(fmt, ...)	ob_log(LOG_ERR, fmt, ##__VA_ARGS__)

#endif
