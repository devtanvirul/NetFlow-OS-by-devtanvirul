/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_UPLINK_OBSERVATION_H
#define NF_UPLINK_OBSERVATION_H
#include "netconfig.h"
/* Candidate-only read-only Linux IPv4 main-table observation. Trusted caller
 * supplies interface name; not a request parameter. Requires a single
 * non-point-to-point global address and gateway default, two matching dumps,
 * canonical IPv4 policy rules only (noncanonical rules rejected).
 * No atomicity, IPv6 or connectivity/activation authorization. */
nf_uplink_ipv4_result nf_observe_uplink_ipv4(const char *name,int guest);
#endif
