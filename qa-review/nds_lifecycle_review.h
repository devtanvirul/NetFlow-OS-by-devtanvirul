/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_NDS_LIFECYCLE_REVIEW_H
#define NF_NDS_LIFECYCLE_REVIEW_H
#include "topology_service_exec.h"
/* Review-only bridge between the native service executor and existing
 * openNDS probes. Native provider must inspect trusted procd/process identity,
 * complete nft table inventory and pinned reconcile-nds --nds-ready result.
 * Unknown/error is NEVER absence. Positive status is not portal auth proof.
 * All provider calls must finish before end_ms and must not mutate state.
 * A caller must independently maintain continuous containment. */
typedef enum { NF_NDS_UNKNOWN=0,NF_NDS_ABSENT=1,NF_NDS_PRESENT=2 } nf_nds_presence;
typedef struct {
 nf_nds_presence daemon,table;
 int pinned_config,control_ready;
 uint64_t instance; /* trusted supplemental generation */
 uint64_t native_instance; /* independently observed PID and kernel start ticks */
} nf_nds_lifecycle_sample;
typedef int (*nf_nds_sample_fn)(void *,int64_t,nf_nds_lifecycle_sample *);
typedef struct {
 nf_nds_sample_fn sample;
 void *sample_ctx;
 nf_service_verify_fn other;
 void *other_ctx;
} nf_nds_lifecycle_context;
/* Three consecutive stable samples at least 100 ms apart. Stop requires
 * explicit daemon and table absence, start requires matching instance,
 * config and control readiness. Other steps delegate, never default pass. */
int nf_nds_lifecycle_verify(void *opaque,nf_reload_step step,int64_t end_ms);
#endif
