/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_UNIFIED_HEALTH_REVIEW_H
#define NF_UNIFIED_HEALTH_REVIEW_H
#include "topology_service_exec.h"
#include "uplink_observation.h"
#include <sys/types.h>
/* Review-only composition of native observations. The mandatory supplemental
 * provider is NOT implemented here; it must supply independently qualified
 * evidence (not configuration intent or command exit). No production caller.
 * Guard proof includes continuous containment and disabled hardware offload.
 * Network proof includes live DHCP provenance, wireless inventory,
 * DSA/VLAN and IPv6 packet isolation beyond the narrow IPv4-only
 * native inventory/address/forwarding readbacks. DHCP proof includes visibility and continuous socket ownership,
 * loaded interface policy, protocol responses and odhcpd runtime state beyond native checks. Firewall proof includes exact
 * fw4 chains and local input policy beyond the required native prefix
 * checks. Firewall and final health both require the narrow empty-heartbeat
 * post-reload profile; populated runtime heartbeat remains unqualified.
 * Web proof includes visibility and continuous ownership, actual TLS/CGI/authenticated
 * management and isolation beyond native listener/identity/argv evidence;
 * stopped proof includes independent visibility, absence and no respawn. */
typedef enum {
 NF_PROOF_CONTAINMENT=1,NF_PROOF_NETWORK,NF_PROOF_FIREWALL,NF_PROOF_DHCP,
 NF_PROOF_WEB_STOP,NF_PROOF_WEB_START,NF_PROOF_NDS_ABSENT,NF_PROOF_NDS_RUNNING,
 NF_PROOF_NDS_CONFIG,NF_PROOF_END_TO_END
} nf_health_proof;
typedef int (*nf_health_proof_fn)(void *,nf_health_proof,pid_t,int64_t,uint64_t *);
typedef struct {
 nf_uplink uplink;
 int guest;
 const nf_bridge_member *members;
 unsigned member_count;
 nf_health_proof_fn proof;
 void *proof_ctx;
} nf_unified_health;
int nf_unified_health_verify(void *opaque,nf_reload_step step,int64_t end_ms);
#endif
