/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_TOPOLOGY_TRANSACTION_REVIEW_H
#define NF_TOPOLOGY_TRANSACTION_REVIEW_H
#include "topology_recovery.h"
/* Review-only composition. Caller holds the exclusive journal lock, owns
 * all files, authenticates and validates the immutable candidate and
 * establishes continuous old/new topology containment BEFORE entry.
 * Never use the current fixed bridge guard for this path. No production
 * activation, confirmation endpoint, audit acknowledgement or guard-open.
 * Decision checks the session and absolute deadline; recovery never uses it.
 * All callbacks must be bounded and synchronous; no hard-real-time promise. */
typedef struct {
 int journal,active;
 unsigned scope;
 int64_t deadline;
 nf_reload_step_fn step;
 void *step_ctx;
 nf_decision_fn decision;
 void *decision_ctx;
} nf_topology_transaction;
static inline int nf_topology_current(nf_topology_transaction *t){
 return t->decision(t->decision_ctx,t->deadline)==1;
}
static inline int nf_topology_apply_step(void *ctx,nf_reload_step step){
 nf_topology_transaction *t=ctx;
 return nf_topology_current(t)&&t->step(t->step_ctx,step)==1&&nf_topology_current(t);
}
static inline int nf_topology_publication_check(void *ctx,int64_t deadline){
 nf_topology_transaction *t=ctx;
 return deadline==t->deadline&&nf_topology_apply_step(t,NF_RELOAD_CHECK_GUARD);
}
static inline int nf_topology_apply_reload(void *ctx){
 nf_topology_transaction *t=ctx;
 unsigned scope;
 return nf_live_pending_scope(t->journal,&scope)&&scope==t->scope&&
   nf_live_next_matches(t->journal,t->active)&&
   nf_topology_reload(scope,nf_topology_apply_step,t)&&
   nf_live_next_matches(t->journal,t->active);
}
static inline int nf_topology_failure_recovery(void *ctx){
 nf_topology_transaction *t=ctx;
 return nf_topology_recover_pending(t->journal,t->active,t->step,t->step_ctx);
}
static inline int nf_topology_begin_review(int journal,int active,int candidate,int64_t deadline,const char *id,const char *owner,nf_reload_step_fn step,void *step_ctx,nf_decision_fn decision,void *decision_ctx){
 unsigned scope;
 if(!step||!decision||deadline<=0||!nf_live_change_scope(active,candidate,&scope)||!scope)return 0;
 nf_topology_transaction t={journal,active,scope,deadline,step,step_ctx,decision,decision_ctx};
 return nf_live_begin_owned_guarded_recovery(journal,active,candidate,deadline,id,owner,
   nf_topology_apply_reload,&t,nf_topology_publication_check,&t,nf_topology_failure_recovery,&t);
}
#endif
