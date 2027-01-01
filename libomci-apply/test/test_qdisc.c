// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include "../tc.c"
#include "test.h"

#define T_IFINDEX	7
#define T_TCONT		1

static struct oa_tc_observed observed;

static void t_qdisc_show(bool reported, uint8_t offload)
{
	struct qdisc_dump dump = {
		.observed = &observed,
		.ifindex = T_IFINDEX,
	};
	struct tcmsg tcm = {
		.tcm_ifindex = T_IFINDEX,
		.tcm_parent = TC_H_MAKE(OA_TC_MQ_HANDLE, T_TCONT + 1),
	};
	struct nl_msg *msg = nlmsg_alloc_simple(RTM_NEWQDISC, 0);
	struct nlattr *opts;

	memset(&observed, 0, sizeof(observed));
	CHECK(msg);
	if (!msg)
		return;
	CHECK_EQ(nlmsg_append(msg, &tcm, sizeof(tcm), 0), 0);
	CHECK_EQ(nla_put_string(msg, TCA_KIND, "ets"), 0);
	if (reported)
		CHECK_EQ(nla_put_u8(msg, TCA_HW_OFFLOAD, offload), 0);
	opts = nla_nest_start(msg, TCA_OPTIONS);
	CHECK_EQ(nla_put_u8(msg, TCA_ETS_NBANDS, OA_BANDS), 0);
	nla_nest_end(msg, opts);
	CHECK_EQ(qdisc_show(msg, &dump), NL_OK);
	nlmsg_free(msg);
}

static void qdisc_offloaded_test(void)
{
	t_qdisc_show(true, 1);
	CHECK_EQ(observed.n_qdiscs, 1);
	CHECK(observed.qdiscs[0].ets);
	CHECK_EQ(observed.qdiscs[0].tcont_index, T_TCONT);
	CHECK(observed.qdiscs[0].offloaded);

	t_qdisc_show(true, 0);
	CHECK(observed.qdiscs[0].ets);
	CHECK(!observed.qdiscs[0].offloaded);

	t_qdisc_show(false, 0);
	CHECK(observed.qdiscs[0].ets);
	CHECK(!observed.qdiscs[0].offloaded);
}

int main(void)
{
	qdisc_offloaded_test();
	return t_report("test-qdisc");
}
