/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_NFT_GUARD_REVIEW_H
#define NF_NFT_GUARD_REVIEW_H
#include <stddef.h>
/* Only a complete, successfully captured native nft -j list ruleset
 * snapshot from the trusted network namespace is eligible. No commands
 * or mutations here. Exact empty drop-policy guard chains, no flowtables,
 * and explicit openNDS table presence/absence. Not atomic containment,
 * hardware-offload proof, fw4 rule verification or service readiness. */
typedef struct {int nds_present;} nf_nft_guard_inventory;
int nf_nft_guard_parse(const char *text,size_t len,nf_nft_guard_inventory *out);
#endif
