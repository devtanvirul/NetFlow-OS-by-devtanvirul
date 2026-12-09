/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_UPLINK_OBSERVATION_H
#define NF_UPLINK_OBSERVATION_H
#include "netconfig.h"
#include <stdint.h>
/* Candidate-only read-only Linux IPv4 main-table observation. Trusted caller
 * supplies interface name; not a request parameter. Requires a single
 * non-point-to-point global address and gateway default, two matching dumps,
 * canonical IPv4 policy rules only (noncanonical rules rejected).
 * No atomicity, IPv6 or connectivity/activation authorization. */
nf_uplink_ipv4_result nf_observe_uplink_ipv4(const char *name,int guest);
/* Review-only fixed wired DHCP topology address readiness. Two matching
 * observations of WAN/main routes/canonical policy and local /24 addresses.
 * Disabled guest requires br-guest absent. No bridge type/port membership,
 * netifd lease origin, IPv6, link carrier, connectivity or activation proof.
 * Absolute monotonic deadline, internally capped at 1500 ms. */
int nf_observe_wired_dhcp_topology(int guest,int64_t end_ms);
/* Match the same validated kernel snapshot against trusted netifd fields. */
int nf_observe_wired_dhcp_match(int guest,const char *local,unsigned prefix,const char *gateway,int64_t end_ms);
/* Fixed Cudy logical port layout plus caller-verified wireless inventory.
 * Inventory is trusted native state, never request input. All expected
 * members must exist and be attached exactly; unexpected members fail.
 * This does not authenticate radio/DSA hardware, VLANs or offload state.
 * Guest-disabled rejects br-guest. Two bounded link dumps, not atomic. */
typedef enum { NF_BRIDGE_PERSONAL=1, NF_BRIDGE_SUBSCRIBER=2, NF_BRIDGE_GUEST=3 } nf_bridge_zone;
typedef struct { const char *name; nf_bridge_zone zone; } nf_bridge_member;
int nf_observe_bridge_membership(int guest,const nf_bridge_member *extra,unsigned count,int64_t end_ms);
/* Mode-specific kernel address/peer/default-route evidence. WISP device
 * must be independently authenticated as station; PPPoE link must be
 * independently authenticated as actual PPP session. No activation proof. */
int nf_observe_mode_uplink_match(nf_uplink mode,const char *device,int guest,const char *local,unsigned prefix,const char *gateway,int64_t end_ms);
/* Includes physical WAN and expected L3 uplink, both unenslaved.
 * Trusted station/PPP provenance and hardware isolation are separate. */
int nf_observe_mode_bridge_membership(nf_uplink mode,const char *device,int guest,
 const nf_bridge_member *extra,unsigned count,int64_t end_ms);
#endif
