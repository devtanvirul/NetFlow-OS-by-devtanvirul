/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_NETWORK_POLICY_REVIEW_H
#define NF_NETWORK_POLICY_REVIEW_H
#include <stddef.h>
#include <stdint.h>
#include "netconfig.h"
/* Narrow wired IPv4-only review profile. Reject unknown native interfaces
 * or configured IPv6 assignments; permit kernel link-local and loopback only.
 * No network changes or IPv6 disable. Not proof of IPv6 L2 isolation,
 * packet forwarding behavior, DSA hardware or hardware flow-table state. */
int nf_network_inventory_parse(const char *,size_t,int guest);
int nf_offload_config_parse(const char *,size_t);
int nf_ipv6_kernel_observe(int64_t end_ms);
/* Exact DHCP pool and explicit narrow IPv4 review mode, not active daemon proof. */
int nf_dhcp_policy_parse(const char *,size_t,int guest);
int nf_network_mode_inventory_parse(const char *,size_t,nf_uplink,const char *device,int guest);
int nf_dhcp_mode_policy_parse(const char *,size_t,nf_uplink mode,int guest);
#endif
