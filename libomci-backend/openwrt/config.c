// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <string.h>

#include <uci.h>

#include "internal.h"

static struct uci_context *ctx;
static struct uci_package *pkg;

/**
 * ob_config_load - read the configuration of the stack
 * @package: the name of the configuration, on OpenWrt the uci package
 *
 * Return: 0, or a negative errno when it cannot be read.
 */
int ob_config_load(const char *package)
{
	ob_config_free();
	ctx = uci_alloc_context();
	if (!ctx)
		return -ENOMEM;
	if (uci_load(ctx, package, &pkg) != UCI_OK || !pkg) {
		ob_log(LOG_ERR, "config: cannot load /etc/config/%s", package);
		ob_config_free();
		return -ENOENT;
	}
	return 0;
}

/**
 * section_get - one section of one type of the loaded package
 * @type: the section type
 * @index: which section of that type, from 0
 *
 * Return: the section, or NULL when there is none.
 */
static struct uci_section *section_get(const char *type, unsigned int index)
{
	struct uci_element *element;

	if (!pkg)
		return NULL;
	uci_foreach_element(&pkg->sections, element) {
		struct uci_section *section = uci_to_section(element);

		if (strcmp(section->type, type))
			continue;
		if (!index--)
			return section;
	}
	return NULL;
}

/**
 * ob_config_count - the number of sections of one type
 * @type: the section type
 *
 * Return: the count, in the order of the configuration.
 */
unsigned int ob_config_count(const char *type)
{
	unsigned int n = 0;

	while (section_get(type, n))
		n++;
	return n;
}

/**
 * ob_config_get - one option of one section
 * @type: the section type
 * @index: which section of that type, from 0
 * @option: the option
 *
 * Return: the text, valid until ob_config_free(), or NULL when the
 * section or the option is absent.
 */
const char *ob_config_get(const char *type, unsigned int index,
			  const char *option)
{
	struct uci_section *section = section_get(type, index);

	if (!section)
		return NULL;
	return uci_lookup_option_string(ctx, section, option);
}

/**
 * ob_config_free - release what ob_config_load() read
 */
void ob_config_free(void)
{
	if (ctx)
		uci_free_context(ctx);
	ctx = NULL;
	pkg = NULL;
}
