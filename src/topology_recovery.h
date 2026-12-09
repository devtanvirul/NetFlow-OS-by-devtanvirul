/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_TOPOLOGY_RECOVERY_H
#define NF_TOPOLOGY_RECOVERY_H
#include "topology_reload.h"
/* Isolated recovery adapter. The caller holds the journal lock and exclusive
 * authority over active files, and has established continuous containment
 * covering both old/new topology throughout file restore and service changes.
 * A sampled CHECK_GUARD is NOT a replacement for continuous containment.
 * No current production caller or qualified native topology guard exists.
 * Only invoke for a pending transaction; zero-change pending transactions
 * conservatively use full reload. Receipt/audit acknowledgement stays outside.
 * No session, clock or guard-open operation is used for recovery. */
typedef struct {
 int journal,active;
 unsigned scope;
 nf_reload_step_fn step;
 void *ctx;
} nf_topology_recovery_context;
static inline int nf_topology_recovery_reload(void *opaque){
 nf_topology_recovery_context *r=opaque;
 unsigned scope;
 if(!nf_live_pending_scope(r->journal,&scope)||scope!=r->scope||
    !nf_live_prior_matches(r->journal,r->active))return 0;
 if(!nf_topology_reload(scope?scope:NF_CHANGE_ALL,r->step,r->ctx))return 0;
 return nf_live_prior_matches(r->journal,r->active);
}
static inline int nf_topology_recover_pending(int journal,int active,nf_reload_step_fn step,void *ctx){
 unsigned scope;
 if(!step||!nf_live_pending_scope(journal,&scope))return 0;
 if(step(ctx,NF_RELOAD_CHECK_GUARD)!=1)return 0;
 nf_topology_recovery_context r={journal,active,scope,step,ctx};
 return nf_live_recover(journal,active,nf_topology_recovery_reload,&r);
}
#endif
