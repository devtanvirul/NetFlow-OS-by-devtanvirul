/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_TOPOLOGY_SERVICE_EXEC_H
#define NF_TOPOLOGY_SERVICE_EXEC_H
#include "topology_reload.h"
/* REVIEW ONLY: not linked into any installed service. The caller must supply
 * trusted bounded native verification, a continuously enforced old/new
 * topology guard, journal serialization and exclusive config ownership.
 * A command exit is not service readiness. No guard-open operation exists.
 * The verifier receives an absolute monotonic millisecond deadline and must
 * return exactly 1 only for the requested actual state. It must never mutate
 * configuration or extend the deadline. This adapter cannot bound an
 * incorrectly implemented verifier or guarantee procd/netifd async completion. */
typedef int (*nf_service_verify_fn)(void *ctx,nf_reload_step step,int64_t end_ms);
typedef struct {
 nf_service_verify_fn verify;
 void *verify_ctx;
 unsigned timeout_ms;
} nf_topology_service_context;
int nf_topology_service_step(void *opaque,nf_reload_step step);
/* Preserve the per-step limit, additionally cap at a shared absolute
 * operation deadline. Never refresh that deadline between steps. */
int nf_topology_service_step_until(void *opaque,nf_reload_step step,int64_t absolute_end);
#endif
