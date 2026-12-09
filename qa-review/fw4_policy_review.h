/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_FW4_POLICY_REVIEW_H
#define NF_FW4_POLICY_REVIEW_H
#include <stddef.h>
/* Review-only post-reload snapshot check. Requires complete successful
 * nft -j list ruleset from the trusted namespace. Checks the exact first
 * eight input and first six forward rules from approved NetFlow includes,
 * base-chain metadata, and empty timeout ifname heartbeat set. Rejects
 * flowtables. No proof of subsequent stock policy, other base chains,
 * hardware offload, ongoing containment or authenticated connectivity.
 * A populated heartbeat is outside this narrow post-reload profile. */
int nf_fw4_policy_parse(const char *text,size_t len);
/* Runtime sampled inet fw4 table only: accepts empty heartbeat or one
 * br-subscriber element with timeout <=12s and bounded expiry. Does not
 * qualify other tables, offload or continuous containment. */
int nf_fw4_runtime_policy_parse(const char *text,size_t len);
/* Exact installed fixed L3/L2 transaction guard; sampled only. */
int nf_tx_guard_policy_parse(const char *text,size_t len);
/* Complete fixed bridge nf_l2 table or exact inet nf_guard forward chain.
 * No proof of per-customer chains, global offload or continuous integrity. */
int nf_runtime_guard_policy_parse(const char *,size_t,int l2,const char *wan);
/* Empty global nft flowtable inventory, successful fixed command only. */
int nf_runtime_no_flowtables_parse(const char *,size_t);
int nf_runtime_nds_table_parse(const char *,size_t);
#endif
