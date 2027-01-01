/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef OMCID_TEST_H
#define OMCID_TEST_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GET_MASK		1
#define GET_VALUES		3
#define GET_OPT_MASK		(GET_VALUES + OMCI_GET_VALUES_BASELINE)
#define GET_EXEC_MASK		(GET_OPT_MASK + 2)
#define GET_EXT_OPT_MASK	3
#define GET_EXT_EXEC_MASK	5
#define GET_EXT_VALUES		7

static int test_failures;
static int test_checks;

/**
 * CHECK() - count a check and report it when its condition is false
 * @cond: the condition that must hold
 */
#define CHECK(cond) do {						\
	test_checks++;							\
	if (!(cond)) {							\
		test_failures++;					\
		fprintf(stderr,						\
			"%s:%d: check failed: %s\n",			\
			__FILE__, __LINE__, #cond);			\
	}								\
} while (0)

/**
 * CHECK_EQ() - count a check and report it when two integers differ
 * @a: the value the test got
 * @b: the value the test expects
 *
 * Both values are compared as long long.
 */
#define CHECK_EQ(a, b) do {						\
	long long _a = (long long)(a), _b = (long long)(b);		\
	test_checks++;							\
	if (_a != _b) {							\
		test_failures++;					\
		fprintf(stderr,						\
			"%s:%d: %s = %lld, expected %s = %lld\n",	\
			__FILE__, __LINE__, #a, _a, #b, _b);		\
	}								\
} while (0)

/**
 * CHECK_MEM() - count a check and report it when two buffers differ
 * @a: the bytes the test got
 * @b: the bytes the test expects
 * @len: the number of bytes to compare
 */
#define CHECK_MEM(a, b, len) do {					\
	test_checks++;							\
	if (memcmp((a), (b), (len))) {					\
		test_failures++;					\
		fprintf(stderr,						\
			"%s:%d: %s differs from %s over %zu bytes\n",	\
			__FILE__, __LINE__, #a, #b, (size_t)(len));	\
	}								\
} while (0)

/**
 * test_report - print the check and failure counts of a test program
 * @name: the name of the program
 *
 * Return: 0 when every check passed, 1 otherwise.
 */
static inline int test_report(const char *name)
{
	fprintf(stderr, "%s: %d checks, %d failures\n", name, test_checks,
		test_failures);
	return test_failures ? 1 : 0;
}

#endif
