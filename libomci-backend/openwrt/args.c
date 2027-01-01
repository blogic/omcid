// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>

#include "internal.h"

/**
 * ob_arg_u32 - an argument of a bus method as an unsigned 32 bit number
 * @attr: the argument as the caller sent it
 * @out: the value
 *
 * A caller such as `ubus call` sends a number as the smallest signed type
 * that holds it, so a value of 2^31 or more arrives as a 64 bit number.
 *
 * Return: 0, or -EINVAL for a value that is no number, is negative or
 * does not fit 32 bits.
 */
int ob_arg_u32(struct blob_attr *attr, uint32_t *out)
{
	int64_t value;

	switch (blobmsg_type(attr)) {
	case BLOBMSG_TYPE_INT8:
		value = blobmsg_get_u8(attr);
		break;
	case BLOBMSG_TYPE_INT16:
		value = (int16_t)blobmsg_get_u16(attr);
		break;
	case BLOBMSG_TYPE_INT32:
		value = (int32_t)blobmsg_get_u32(attr);
		break;
	case BLOBMSG_TYPE_INT64:
		value = (int64_t)blobmsg_get_u64(attr);
		break;
	default:
		return -EINVAL;
	}
	if (value < 0 || value > UINT32_MAX)
		return -EINVAL;
	*out = value;
	return 0;
}
