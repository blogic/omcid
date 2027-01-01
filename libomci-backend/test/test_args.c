// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "internal.h"
#include "test.h"

/**
 * t_field - the last field added to a message
 * @buf: the message
 *
 * Return: the field.
 */
static struct blob_attr *t_field(struct blob_buf *buf)
{
	struct blob_attr *cur, *last = NULL;
	size_t rem = blobmsg_data_len(buf->head);

	__blob_for_each_attr(cur, blobmsg_data(buf->head), rem)
		last = cur;
	return last;
}

/**
 * test_numbers - each number type that fits 32 bits unsigned is taken
 */
static void test_numbers(void)
{
	static struct blob_buf buf;
	uint32_t value = 0;

	blob_buf_init(&buf, 0);
	blobmsg_add_u32(&buf, "a", 7);
	CHECK(ob_arg_u32(t_field(&buf), &value) == 0 && value == 7);
	blobmsg_add_u8(&buf, "b", 1);
	CHECK(ob_arg_u32(t_field(&buf), &value) == 0 && value == 1);
	blobmsg_add_u64(&buf, "c", 0x80000000ull);
	CHECK(ob_arg_u32(t_field(&buf), &value) == 0 && value == 0x80000000u);
	blobmsg_add_u64(&buf, "d", UINT32_MAX);
	CHECK(ob_arg_u32(t_field(&buf), &value) == 0 && value == UINT32_MAX);
	blob_buf_free(&buf);
}

/**
 * test_refused - a negative, too large or text value is refused
 */
static void test_refused(void)
{
	static struct blob_buf buf;
	uint32_t value = 42;

	blob_buf_init(&buf, 0);
	blobmsg_add_u32(&buf, "a", (uint32_t)-1);
	CHECK(ob_arg_u32(t_field(&buf), &value) == -EINVAL);
	blobmsg_add_u64(&buf, "b", 0x100000000ull);
	CHECK(ob_arg_u32(t_field(&buf), &value) == -EINVAL);
	blobmsg_add_string(&buf, "c", "7");
	CHECK(ob_arg_u32(t_field(&buf), &value) == -EINVAL);
	CHECK(value == 42);
	blob_buf_free(&buf);
}

/**
 * main - run the cases of the arguments of the bus methods
 *
 * The arguments come as `ubus call` sends them.
 *
 * Return: 0 when every check passed, else 1.
 */
int main(void)
{
	test_numbers();
	test_refused();
	printf("test-args: %u checks, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
