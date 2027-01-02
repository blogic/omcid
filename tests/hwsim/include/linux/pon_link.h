/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */

#ifndef _UAPI_LINUX_PON_LINK_H
#define _UAPI_LINUX_PON_LINK_H

#include <linux/if_link.h>

#ifndef IFLA_GEM_MAX
/* rtnetlink IFLA_INFO_DATA attributes of the "gem" link kind */
enum {
	IFLA_GEM_UNSPEC,
	IFLA_GEM_ID,

	__IFLA_GEM_MAX
};

#define IFLA_GEM_MAX (__IFLA_GEM_MAX - 1)
#endif

#endif /* _UAPI_LINUX_PON_LINK_H */
