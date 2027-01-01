/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef OMCI_HOOKS_H
#define OMCI_HOOKS_H

#include <stdint.h>

#include "frame.h"
#include "mib.h"

struct omci;

/**
 * enum row_op - what a row of a Set does to a table attribute
 * @ROW_WRITE: store the row, over the row with the same key if one exists
 * @ROW_DELETE: delete the row with the same key
 * @ROW_CLEAR: delete every row
 * @ROW_REJECT: refuse the row
 */
enum row_op {
	ROW_WRITE,
	ROW_DELETE,
	ROW_CLEAR,
	ROW_REJECT,
};

/**
 * struct me_ops - the behavior of one class
 * @class_id: the class
 * @create: check a new instance after its set-by-create attributes are
 *          stored; @exec_mask gets the attributes a parameter error
 *          names
 * @destroy: check the deletion of an instance by the OLT
 * @set_check: check one attribute value of a Set before any attribute is
 *             written; a result other than 0 refuses the whole Set with
 *             that result. It has no side effect.
 * @set_values_check: check the values of a Set against each other and
 *                    the stored values before any attribute is written;
 *                    @values holds per mask number the new value of a
 *                    supported, writable attribute that is not a table,
 *                    else NULL. It returns the ME_ATTR_MASK() bits of the
 *                    attributes that are not written and go into the
 *                    execution mask. It has no side effect.
 * @pre_set: check one attribute value, or one row of a table attribute,
 *           before a Set or a set table writes it; a result other than 0
 *           puts the attribute into the execution mask
 * @post_set: act on the attributes of @mask that a Set wrote
 * @get_live: refresh the attributes of @mask before a Get reads them
 * @test: run the test of a test command
 * @row_classify: decide what one row of a Set does to a table attribute;
 *                @key_len gets the number of leading bytes that form its
 *                key
 *
 * A hook validates and stores; it never touches the system. Every hook
 * returns an enum omci_result unless stated otherwise: @get_live returns
 * the ME_ATTR_MASK() bits of the attributes it could not read;
 * @set_values_check returns those of the attributes it refuses.
 */
struct me_ops {
	uint16_t class_id;
	int (*create)(struct omci *omci, struct mib_inst *inst,
		      uint16_t *exec_mask);
	int (*destroy)(struct omci *omci, struct mib_inst *inst);
	int (*set_check)(struct omci *omci, struct mib_inst *inst,
			 unsigned int attr_num, const uint8_t *value);
	uint16_t (*set_values_check)(struct omci *omci, struct mib_inst *inst,
				     const uint8_t *const *values);
	int (*pre_set)(struct omci *omci, struct mib_inst *inst,
		       unsigned int attr_num, const uint8_t *value);
	void (*post_set)(struct omci *omci, struct mib_inst *inst,
			 uint16_t mask);
	uint16_t (*get_live)(struct omci *omci, struct mib_inst *inst,
			     uint16_t mask);
	int (*test)(struct omci *omci, struct mib_inst *inst,
		    const struct omci_frame *req);
	enum row_op (*row_classify)(struct omci *omci, struct mib_inst *inst,
				    unsigned int attr_num, const uint8_t *row,
				    size_t *key_len);
};

#endif
