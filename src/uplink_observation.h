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
#endif
