// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#include <libomci-backend/backend.h>
#include <libpon/pon.h>
#include <libubox/utils.h>

#include "config.h"
#include "log.h"

/**
 * text_copy - copy an option into a text field of the profile
 * @dst: the field, @max + 1 bytes
 * @max: the longest text the field holds
 * @src: the option, or NULL to keep the field
 *
 * A longer option is cut at @max bytes.
 */
static void text_copy(char *dst, size_t max, const char *src)
{
	if (!src)
		return;
	strncpy(dst, src, max);
	dst[max] = '\0';
}

/**
 * credential_fits - whether a credential of the profile fits its field
 * @option: the name of the option, for the log
 * @len: the length of the value in bytes
 * @max: the longest value the field holds
 *
 * A credential is never cut: one that does not fit is logged and left out.
 * The daemon runs as though the option were not set.
 *
 * Return: true when @len is at most @max.
 */
static bool credential_fits(const char *option, size_t len, size_t max)
{
	if (len <= max)
		return true;
	LOG_E("config: %s is longer than %zu bytes and is not used", option,
	      max);
	return false;
}

/**
 * mac_parse - parse a hardware address
 * @text: six hex bytes separated by colons
 * @out: the six bytes, written on success
 *
 * Return: 0, or -1 when @text is no hardware address.
 */
static int mac_parse(const char *text, uint8_t *out)
{
	unsigned int bytes[6];
	unsigned int i;

	if (sscanf(text, "%x:%x:%x:%x:%x:%x", &bytes[0], &bytes[1], &bytes[2],
		   &bytes[3], &bytes[4], &bytes[5]) != 6)
		return -1;
	for (i = 0; i < ARRAY_SIZE(bytes); i++) {
		if (bytes[i] > 255)
			return -1;
		out[i] = bytes[i];
	}
	return 0;
}

/**
 * onu_option - read an option of an onu section
 * @index: the section
 * @option: the name of the option
 *
 * Return: the value, or NULL when the section does not set the option.
 */
static const char *onu_option(unsigned int index, const char *option)
{
	return ob_config_get("onu", index, option);
}

/**
 * credential_hex_parse - take a credential in its hex form
 * @option: the name of the option, for the log
 * @text: the hex digits
 * @out: the credential, of @max bytes
 * @max: the longest credential the field holds
 * @len: the length of the credential
 *
 * A credential that does not fit is left out (credential_fits()). The
 * credential changes only when every digit parses.
 *
 * Return: 0, or -1 when @text is not hex.
 */
static int credential_hex_parse(const char *option, const char *text,
				uint8_t *out, size_t max, size_t *len)
{
	if (!credential_fits(option, strlen(text) / 2, max))
		return 0;
	if (!pon_hex_parse(text, out, max, len))
		return 0;
	LOG_E("config: %s is not hex", option);
	return -1;
}

/**
 * credential_text_take - take a credential in its text form
 * @option: the name of the option
 * @index: the onu section
 * @out: the credential, of @max bytes
 * @max: the longest credential the field holds
 * @len: the length of the credential
 *
 * A credential that does not fit is left out (credential_fits()).
 */
static void credential_text_take(const char *option, unsigned int index,
				 uint8_t *out, size_t max, size_t *len)
{
	const char *value = onu_option(index, option);

	if (!value || !credential_fits(option, strlen(value), max))
		return;
	memcpy(out, value, strlen(value));
	*len = strlen(value);
}

/**
 * psk_hex_parse - take the pre-shared key of the OMCI authentication
 * @cfg: the profile
 * @text: the hex digits
 *
 * A key of another length than PON_KEY_LEN bytes is logged and left out,
 * as an over-long credential is (credential_fits()). The parse buffer is
 * wiped.
 *
 * Return: 0, or -1 when @text is not hex.
 */
static int psk_hex_parse(struct omcid_config *cfg, const char *text)
{
	uint8_t psk[PON_KEY_LEN];
	size_t len;

	if (!credential_fits("psk_hex", strlen(text) / 2, sizeof(psk)))
		return 0;
	if (pon_hex_parse(text, psk, sizeof(psk), &len)) {
		LOG_E("config: psk_hex is not hex");
		return -1;
	}
	if (len != sizeof(psk)) {
		explicit_bzero(psk, sizeof(psk));
		LOG_E("config: psk_hex is not %zu bytes and is not used",
		      sizeof(psk));
		return 0;
	}
	memcpy(cfg->psk, psk, sizeof(psk));
	explicit_bzero(psk, sizeof(psk));
	cfg->psk_set = true;
	return 0;
}

/**
 * onu_section - read the options of the onu section
 * @cfg: the profile
 * @index: the section
 *
 * A registration id, a password, a LOID or a LOID password longer than its
 * field is left out (credential_fits()), as is a pre-shared key of another
 * length than 16 bytes.
 *
 * Return: 0, or -1 for a serial number, a registration id, a password or a
 * pre-shared key that does not parse.
 */
static int onu_section(struct omcid_config *cfg, unsigned int index)
{
	const char *value;

	value = onu_option(index, "serial");
	if (value && *value) {
		if (pon_serial_parse(value, cfg->serial)) {
			LOG_E(
			      "config: serial '%s' is not four characters and eight hex digits",
			      value);
			return -1;
		}
		cfg->serial_set = true;
	}

	value = onu_option(index, "optics_hwmon");
	if (value && *value)
		text_copy(cfg->optics_hwmon, OMCID_TEXT_MAX, value);

	credential_text_take("registration_id", index, cfg->registration_id,
			     PON_REGID_MAX, &cfg->registration_id_len);
	value = onu_option(index, "registration_id_hex");
	if (value && *value &&
	    credential_hex_parse("registration_id_hex", value,
				 cfg->registration_id, PON_REGID_MAX,
				 &cfg->registration_id_len))
		return -1;

	credential_text_take("password", index, cfg->password,
			     PON_PASSWORD_MAX, &cfg->password_len);
	value = onu_option(index, "password_hex");
	if (value && *value &&
	    credential_hex_parse("password_hex", value, cfg->password,
				 PON_PASSWORD_MAX, &cfg->password_len))
		return -1;

	value = onu_option(index, "psk_hex");
	if (value && *value && psk_hex_parse(cfg, value))
		return -1;

	value = onu_option(index, "loid");
	if (value && credential_fits("loid", strlen(value), OMCID_LOID_MAX))
		text_copy(cfg->loid, OMCID_LOID_MAX, value);
	value = onu_option(index, "loid_password");
	if (value && credential_fits("loid_password", strlen(value),
				     OMCID_LOID_PW_MAX))
		text_copy(cfg->loid_password, OMCID_LOID_PW_MAX, value);
	text_copy(cfg->version, OMCID_VERSION_MAX,
		  onu_option(index, "version"));
	text_copy(cfg->equipment_id, OMCID_EQUIPMENT_MAX,
		  onu_option(index, "equipment_id"));
	text_copy(cfg->manufacturer, OMCID_TEXT_MAX,
		  onu_option(index, "manufacturer"));
	text_copy(cfg->model, OMCID_TEXT_MAX, onu_option(index, "model"));

	value = onu_option(index, "log_level");
	if (value)
		cfg->log_level = atoi(value);
	return 0;
}

/**
 * uni_sections - read the subscriber ports
 * @cfg: the profile
 *
 * A uni section without a device is skipped, as is every section after
 * the first OMCID_UNI_MAX.
 */
static void uni_sections(struct omcid_config *cfg)
{
	unsigned int i, count = ob_config_count("uni");

	for (i = 0; i < count; i++) {
		const char *device = ob_config_get("uni", i, "device");

		if (!device || cfg->n_uni >= OMCID_UNI_MAX)
			continue;
		text_copy(cfg->uni[cfg->n_uni].device, IFNAMSIZ - 1, device);
		cfg->n_uni++;
	}
}

/**
 * iphost_sections - read the IP hosts
 * @cfg: the profile
 *
 * An iphost section without a valid mac option still counts; its address
 * is derived later. Every section after the first OMCID_IPHOST_MAX is
 * skipped.
 */
static void iphost_sections(struct omcid_config *cfg)
{
	unsigned int i, count = ob_config_count("iphost");

	for (i = 0; i < count; i++) {
		const char *mac = ob_config_get("iphost", i, "mac");
		struct omcid_iphost *iphost;

		if (cfg->n_iphost >= OMCID_IPHOST_MAX)
			continue;
		iphost = &cfg->iphost[cfg->n_iphost++];
		if (mac && !mac_parse(mac, iphost->mac))
			iphost->mac_set = true;
	}
}

/**
 * config_load - read the board profile
 * @cfg: the profile, overwritten
 * @package: the name of the configuration, normally "omci"
 *
 * Return: 0, or -1 when the configuration cannot be loaded or names a
 * serial number, a registration id or a password that does not parse.
 */
int config_load(struct omcid_config *cfg, const char *package)
{
	unsigned int i, count;

	memset(cfg, 0, sizeof(*cfg));
	cfg->log_level = LOG_INFO;
	strcpy(cfg->version, "OpenWrt");
	strcpy(cfg->optics_hwmon, "an8901");

	if (ob_config_load(package))
		return -1;

	count = ob_config_count("onu");
	for (i = 0; i < count; i++) {
		if (onu_section(cfg, i)) {
			ob_config_free();
			return -1;
		}
	}
	count = ob_config_count("veip");
	for (i = 0; i < count; i++) {
		text_copy(cfg->veip_device, IFNAMSIZ - 1,
			  ob_config_get("veip", i, "device"));
		cfg->veip = true;
	}
	uni_sections(cfg);
	iphost_sections(cfg);

	ob_config_free();
	return 0;
}
