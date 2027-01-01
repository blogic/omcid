/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: board profile
 *
 * The board profile from /etc/config/omci.
 */
#ifndef OMCID_CONFIG_H
#define OMCID_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <net/if.h>

#include <libpon/pon.h>

#define OMCID_UNI_MAX		8
#define OMCID_IPHOST_MAX	2
#define OMCID_LOID_MAX		24
#define OMCID_LOID_PW_MAX	12
#define OMCID_VERSION_MAX	14
#define OMCID_EQUIPMENT_MAX	20
#define OMCID_TEXT_MAX		25

/**
 * struct omcid_uni - a subscriber port of the profile
 * @device: the network device of the port
 */
struct omcid_uni {
	char device[IFNAMSIZ];
};

/**
 * struct omcid_iphost - an IP host of the profile
 * @mac: the hardware address of the IP host
 * @mac_set: @mac holds an address
 * @mac_derived: omcid derived @mac from the address of the data interface
 *		 of the PON device
 */
struct omcid_iphost {
	uint8_t mac[6];
	bool mac_set;
	bool mac_derived;
};

/**
 * struct omcid_config - the board profile
 * @serial: the serial number, four vendor characters and four bytes
 * @serial_set: the profile names a serial number
 * @registration_id: the registration id
 * @registration_id_len: the length of @registration_id, 0 for none
 * @password: the PLOAM password of a G-PON device
 * @password_len: the length of @password, 0 for none
 * @loid: the logical ONU id, a string
 * @loid_password: the password of the logical ONU id, a string
 * @psk: the pre-shared key of the OMCI authentication, wiped once the
 *       core took it
 * @psk_set: the profile names @psk
 * @version: the version text of the ONU and of the committed image
 * @equipment_id: the equipment id of the ONU
 * @manufacturer: the manufacturer text of the ONU
 * @model: the model text of the ONU
 * @veip_device: the network device of the VEIP, empty for the data
 *		 interface of the PON device
 * @optics_hwmon: the hwmon name that the driver of the optical module
 *		  registers; the ANI-G self test and the optical alarms read
 *		  their values from it
 * @veip: the profile has a VEIP
 * @uni: the subscriber ports
 * @n_uni: the number of entries of @uni
 * @iphost: the IP hosts
 * @n_iphost: the number of entries of @iphost
 * @log_level: the syslog threshold
 */
struct omcid_config {
	uint8_t serial[PON_SERIAL_LEN];
	bool serial_set;
	uint8_t registration_id[PON_REGID_MAX];
	size_t registration_id_len;
	uint8_t password[PON_PASSWORD_MAX];
	size_t password_len;
	char loid[OMCID_LOID_MAX + 1];
	char loid_password[OMCID_LOID_PW_MAX + 1];
	uint8_t psk[PON_KEY_LEN];
	bool psk_set;
	char version[OMCID_VERSION_MAX + 1];
	char equipment_id[OMCID_EQUIPMENT_MAX + 1];
	char manufacturer[OMCID_TEXT_MAX + 1];
	char model[OMCID_TEXT_MAX + 1];
	char veip_device[IFNAMSIZ];
	char optics_hwmon[OMCID_TEXT_MAX + 1];
	bool veip;
	struct omcid_uni uni[OMCID_UNI_MAX];
	unsigned int n_uni;
	struct omcid_iphost iphost[OMCID_IPHOST_MAX];
	unsigned int n_iphost;
	int log_level;
};

int config_load(struct omcid_config *cfg, const char *package);

#endif
