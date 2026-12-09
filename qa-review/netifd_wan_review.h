/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_NETIFD_WAN_REVIEW_H
#define NF_NETIFD_WAN_REVIEW_H
#include <stddef.h>
#include "netconfig.h"
typedef struct {char local[16],gateway[16],server[16];unsigned prefix,lease;} nf_netifd_wan;
/* Source-derived from OpenWrt netifd cbb83a1857407a28a63dc09412a1f209195914ef
 * and pinned dhcp.script. Successful trusted network.interface.wan status
 * only. Narrow IPv4 DHCP profile: exactly one active address/default,
 * positive lease duration and DHCP server. Not proof of lease freshness,
 * client identity, IPv6 isolation, or native OpenWrt integration. */
int nf_netifd_wan_parse(const char *data,size_t len,int guest,nf_netifd_wan *out);
/* PPPoE /32 local and explicit remote peer; no DHCP metadata expected.
 * WISP uses independently trusted station name and DHCP lease metadata. */
int nf_netifd_mode_parse(const char *data,size_t len,nf_uplink mode,const char *device,int guest,nf_netifd_wan *out);
#endif
