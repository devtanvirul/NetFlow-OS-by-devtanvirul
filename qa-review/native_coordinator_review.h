/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_NATIVE_COORDINATOR_REVIEW_H
#define NF_NATIVE_COORDINATOR_REVIEW_H
#include "unified_health_review.h"
/* REVIEW ONLY. Trusted owner of journal lock and immutable validated files
 * supplies separate prior/next profiles derived from those exact snapshots,
 * authenticated decision and independent management proof. Continuous
 * containment and all mandatory supplemental providers are prerequisites,
 * not established by this adapter. No guard open, audit ACK or endpoint.
 * Journal deadline is monotonic SECONDS (existing journal ABI).
 * Service deadlines are absolute monotonic MILLISECONDS. Recovery has a
 * separate bounded budget and never consults expired user session.
 * Filesystem sync and trusted callbacks are not hard real-time operations. */
typedef int (*nf_native_management_fn)(void *,int64_t end_ms);
typedef struct {
 int journal,active;
 nf_unified_health *prior,*next;
 nf_decision_fn decision;
 void *decision_ctx;
 nf_native_management_fn management;
 void *management_ctx;
 unsigned step_ms,recovery_ms;
} nf_native_coordinator;
int nf_native_begin_review(nf_native_coordinator *,int candidate,int64_t deadline_s,const char *id,const char *owner);
int nf_native_confirm_review(nf_native_coordinator *,int64_t deadline_s,const char *id,const char *owner);
int nf_native_recover_review(nf_native_coordinator *);
#endif
