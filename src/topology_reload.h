/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_TOPOLOGY_RELOAD_H
#define NF_TOPOLOGY_RELOAD_H
#include "config_journal.h"
/* Inert ordered reload adapter for a future topology coordinator.
 * All operations must be bounded, synchronous, idempotent, and use trusted
 * native implementations. CHECK_GUARD must prove containment of BOTH old and
 * new topology, including traffic during interface recreation; current
 * fixed bridge guard is NOT qualified. No guard-open operation exists here.
 * Recovery uses the same complete sequence, independent of session expiry.
 * Caller supplies immutable scope under journal lock and preserves pending
 * marker and guard on any failure. This header performs no system I/O. */
typedef enum {
 NF_RELOAD_CHECK_GUARD,
 NF_RELOAD_STOP_WEB,
 NF_RELOAD_STOP_OPENNDS,
 NF_RELOAD_NETWORK,
 NF_RELOAD_FIREWALL,
 NF_RELOAD_DHCP,
 NF_RELOAD_START_OPENNDS,
 NF_RELOAD_START_WEB,
 NF_RELOAD_CHECK_HEALTH
} nf_reload_step;
typedef int (*nf_reload_step_fn)(void *ctx,nf_reload_step step);
static inline int nf_topology_reload(unsigned scope,nf_reload_step_fn step,void *ctx){
 if(!step||!scope||(scope&~(unsigned)NF_CHANGE_ALL))return 0;
 static const nf_reload_step full[]={
  NF_RELOAD_STOP_WEB,NF_RELOAD_STOP_OPENNDS,NF_RELOAD_NETWORK,
  NF_RELOAD_FIREWALL,NF_RELOAD_DHCP,NF_RELOAD_START_OPENNDS,
  NF_RELOAD_START_WEB,NF_RELOAD_CHECK_HEALTH
 };
 static const nf_reload_step firewall[]={NF_RELOAD_FIREWALL,NF_RELOAD_CHECK_HEALTH};
 const nf_reload_step *ops=scope==NF_CHANGE_FIREWALL?firewall:full;
 size_t count=scope==NF_CHANGE_FIREWALL?sizeof firewall/sizeof *firewall:sizeof full/sizeof *full;
 if(step(ctx,NF_RELOAD_CHECK_GUARD)!=1)return 0;
 for(size_t i=0;i<count;i++)
  if(step(ctx,ops[i])!=1||step(ctx,NF_RELOAD_CHECK_GUARD)!=1)return 0;
 return 1;
}
#endif
