/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
/**
 * DOC: managed entity dictionary
 *
 * The managed entity classes of ITU-T G.988 (11/2022) clause 9.
 * scripts/gen_me_tables.py generates me_tables.c from me_defs.yaml.
 */
#ifndef OMCI_ME_TABLES_H
#define OMCI_ME_TABLES_H

#include <stddef.h>
#include <stdint.h>

#define ME_ATTR_MAX		16
#define ME_ATTR_MASK(n)		(1u << (16 - (n)))

/**
 * enum me_access - the access bits of an attribute
 * @ME_ACCESS_R: the OLT can read it
 * @ME_ACCESS_W: the OLT can write it
 * @ME_ACCESS_SBC: the OLT sets it by create
 */
enum me_access {
	ME_ACCESS_R		= 1 << 0,
	ME_ACCESS_W		= 1 << 1,
	ME_ACCESS_SBC		= 1 << 2,
};

/**
 * enum me_attr_flags - the properties of an attribute
 * @ME_ATTR_MANDATORY: the dictionary marks it mandatory
 * @ME_ATTR_TABLE: a table attribute, with rows instead of a value
 * @ME_ATTR_AVC: a change sends an attribute value change
 * @ME_ATTR_SUPPORTED: the ONU supports it
 * @ME_ATTR_UPLOAD: the MIB upload carries it
 * @ME_ATTR_NULL_ZERO: a pointer that names no instance with the value 0
 * @ME_ATTR_NULL_ONES: a pointer that names no instance with the value 0xffff
 */
enum me_attr_flags {
	ME_ATTR_MANDATORY	= 1 << 0,
	ME_ATTR_TABLE		= 1 << 1,
	ME_ATTR_AVC		= 1 << 2,
	ME_ATTR_SUPPORTED	= 1 << 3,
	ME_ATTR_UPLOAD		= 1 << 4,
	ME_ATTR_NULL_ZERO	= 1 << 5,
	ME_ATTR_NULL_ONES	= 1 << 6,
};

/**
 * enum me_action - the message types a class accepts
 * @ME_ACT_CREATE: create
 * @ME_ACT_DELETE: delete
 * @ME_ACT_SET: set
 * @ME_ACT_GET: get
 * @ME_ACT_GET_NEXT: get next
 * @ME_ACT_REBOOT: reboot
 * @ME_ACT_TEST: test
 * @ME_ACT_SYNC_TIME: synchronize time
 * @ME_ACT_GET_CURRENT_DATA: get current data
 * @ME_ACT_SET_TABLE: set table
 * @ME_ACT_GET_ALL_ALARMS: get all alarms
 * @ME_ACT_MIB_UPLOAD: MIB upload
 * @ME_ACT_MIB_RESET: MIB reset
 * @ME_ACT_START_SW_DOWNLOAD: start software download
 * @ME_ACT_DOWNLOAD_SECTION: download section
 * @ME_ACT_END_SW_DOWNLOAD: end software download
 * @ME_ACT_ACTIVATE_IMAGE: activate image
 * @ME_ACT_COMMIT_IMAGE: commit image
 */
enum me_action {
	ME_ACT_CREATE		= 1 << 0,
	ME_ACT_DELETE		= 1 << 1,
	ME_ACT_SET		= 1 << 2,
	ME_ACT_GET		= 1 << 3,
	ME_ACT_GET_NEXT		= 1 << 4,
	ME_ACT_REBOOT		= 1 << 5,
	ME_ACT_TEST		= 1 << 6,
	ME_ACT_SYNC_TIME	= 1 << 7,
	ME_ACT_GET_CURRENT_DATA	= 1 << 8,
	ME_ACT_SET_TABLE	= 1 << 9,
	ME_ACT_GET_ALL_ALARMS	= 1 << 10,
	ME_ACT_MIB_UPLOAD	= 1 << 11,
	ME_ACT_MIB_RESET	= 1 << 12,
	ME_ACT_START_SW_DOWNLOAD = 1 << 13,
	ME_ACT_DOWNLOAD_SECTION	= 1 << 14,
	ME_ACT_END_SW_DOWNLOAD	= 1 << 15,
	ME_ACT_ACTIVATE_IMAGE	= 1 << 16,
	ME_ACT_COMMIT_IMAGE	= 1 << 17,
};

/**
 * enum me_creator - who created an instance
 * @ME_CREATED_BY_ONU: the ONU
 * @ME_CREATED_BY_OLT: the OLT, with a create message
 */
enum me_creator {
	ME_CREATED_BY_ONU,
	ME_CREATED_BY_OLT,
};

/**
 * enum me_pm - the performance monitoring kind of a class
 * @ME_PM_NONE: not a PM class
 * @ME_PM_CLASSICAL: classical PM, ITU-T G.988 clause I.4.1
 * @ME_PM_EXTENDED: extended PM with a control block, clause I.4.2
 */
enum me_pm {
	ME_PM_NONE,
	ME_PM_CLASSICAL,
	ME_PM_EXTENDED,
};

/**
 * enum me_class_flags - the properties of a class
 * @ME_CLASS_UPLOAD: the MIB upload carries its instances
 * @ME_CLASS_SUPPORTED: the ONU supports it
 */
enum me_class_flags {
	ME_CLASS_UPLOAD		= 1 << 0,
	ME_CLASS_SUPPORTED	= 1 << 1,
};

struct me_span {
	uint32_t min;
	uint32_t max;
};

/**
 * struct me_attr - an attribute of a class
 * @name: the name in the dictionary
 * @legal: the values the OLT can write, @n_legal runs; NULL for any value
 * @size: the size in bytes; the row size of a table
 * @offset: the offset of the value in &mib_inst.blob; 0xffff for a table
 * @pointer: the class whose instance the value names, or 0
 * @n: the mask number, 1 to 16
 * @access: enum me_access bits
 * @flags: enum me_attr_flags bits
 * @n_legal: the number of runs of @legal
 */
struct me_attr {
	const char *name;
	const struct me_span *legal;
	uint16_t size;
	uint16_t offset;
	uint16_t pointer;
	uint8_t n;
	uint8_t access;
	uint8_t flags;
	uint8_t n_legal;
};

/**
 * struct me_alarm - an alarm of a class
 * @name: the name in the dictionary
 * @n: the alarm number
 */
struct me_alarm {
	const char *name;
	uint8_t n;
};

/**
 * struct me_tca - a threshold crossing alert of a class
 * @name: the name in the dictionary
 * @n: the alarm number the alert uses
 * @threshold: the number of the threshold value it compares with
 * @attr: the mask number of the counter it watches
 */
struct me_tca {
	const char *name;
	uint8_t n;
	uint8_t threshold;
	uint8_t attr;
};

/**
 * struct me_class - a managed entity class
 * @name: the name in the dictionary
 * @attrs: the attributes, @n_attrs of them, in mask number order
 * @alarms: the alarms, @n_alarms of them, or NULL
 * @tcas: the threshold crossing alerts, @n_tcas of them, or NULL
 * @ids: the instances the OLT can create, @n_ids runs; NULL for any
 * @actions: enum me_action bits of the mandatory message types
 * @optional_actions: enum me_action bits of the optional message types
 * @id: the class value, ITU-T G.988 Table 11.2.4-1
 * @blob_size: the size of &mib_inst.blob of an instance
 * @n_attrs: the number of attributes
 * @n_alarms: the number of alarms
 * @n_tcas: the number of threshold crossing alerts
 * @pm: enum me_pm
 * @flags: enum me_class_flags bits
 * @arc_attr: the mask number of the ARC attribute (the ARC interval
 *            follows it), or 0
 * @admin_attr: the mask number of the administrative state, or 0
 * @n_ids: the number of runs of @ids
 */
struct me_class {
	const char *name;
	const struct me_attr *attrs;
	const struct me_alarm *alarms;
	const struct me_tca *tcas;
	const struct me_span *ids;
	uint32_t actions;
	uint32_t optional_actions;
	uint16_t id;
	uint16_t blob_size;
	uint8_t n_attrs;
	uint8_t n_alarms;
	uint8_t n_tcas;
	uint8_t pm;
	uint8_t flags;
	uint8_t arc_attr;
	uint8_t admin_attr;
	uint8_t n_ids;
};

extern const struct me_class me_classes[];
extern const unsigned int me_class_count;

const struct me_class *me_class_find(uint16_t id);

/**
 * me_class_attr - look up an attribute of a class by its mask number
 * @cls: the class
 * @attr_num: the mask number, 1 to 16 (ITU-T G.988 clause A.1.3)
 *
 * Return: the attribute, or NULL when the class has no such attribute.
 */
static inline const struct me_attr *me_class_attr(const struct me_class *cls,
						  unsigned int attr_num)
{
	if (attr_num < 1 || attr_num > cls->n_attrs)
		return NULL;
	return &cls->attrs[attr_num - 1];
}

#endif
