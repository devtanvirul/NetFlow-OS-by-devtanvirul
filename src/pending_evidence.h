/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_PENDING_EVIDENCE_H
#define NF_PENDING_EVIDENCE_H
#include "config_journal.h"
/* Caller owns journal lock; all writers must serialize. Sampled evidence
 * only, not continuous containment, profile derivation or activation.
 * Firewall-only pending scope until actual topology recovery qualifies. */
static inline int nf_pending_evidence(int j,int active,int next,
 nf_reload_fn observe,void *ctx){
 unsigned first,last;
 return observe&&nf_live_owned_pending_matches(j,active,next,&first)&&
  first==NF_CHANGE_FIREWALL&&observe(ctx)==1&&
  nf_live_owned_pending_matches(j,active,next,&last)&&first==last;
}
#endif
