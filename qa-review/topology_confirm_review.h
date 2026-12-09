/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_TOPOLOGY_CONFIRM_REVIEW_H
#define NF_TOPOLOGY_CONFIRM_REVIEW_H
#include "topology_transaction_review.h"
/* Confirmation is review-only: a trusted authenticated caller provides
 * session/deadline check and actual management reachability evidence.
 * The guard must remain closed until terminal audit is durable. */
typedef struct {
 int journal,active;
 nf_reload_step_fn step;
 void *step_ctx;
 nf_decision_fn decision;
 void *decision_ctx;
 nf_reload_fn management;
 void *management_ctx;
} nf_topology_confirmation;
static inline int nf_topology_confirm_health(void *opaque){
 nf_topology_confirmation *c=opaque;
 return c->step(c->step_ctx,NF_RELOAD_CHECK_GUARD)==1&&
        c->step(c->step_ctx,NF_RELOAD_CHECK_HEALTH)==1&&
        c->management(c->management_ctx)==1&&
        c->step(c->step_ctx,NF_RELOAD_CHECK_GUARD)==1;
}
static inline int nf_topology_confirm_decision(void *opaque,int64_t deadline){
 nf_topology_confirmation *c=opaque;
 return c->decision(c->decision_ctx,deadline)==1&&
        c->step(c->step_ctx,NF_RELOAD_CHECK_GUARD)==1&&
        c->decision(c->decision_ctx,deadline)==1;
}
static inline int nf_topology_confirm_recover(void *opaque){
 nf_topology_confirmation *c=opaque;
 return nf_topology_recover_pending(c->journal,c->active,c->step,c->step_ctx);
}
static inline int nf_topology_confirm_review(nf_topology_confirmation *c,int64_t now,const char *id,const char *owner){
 if(!c||!c->step||!c->decision||!c->management)return 0;
 return nf_live_confirm_owned_review(c->journal,c->active,now,id,owner,
    nf_topology_confirm_decision,c,nf_topology_confirm_health,c,nf_topology_confirm_recover,c);
}
#endif
