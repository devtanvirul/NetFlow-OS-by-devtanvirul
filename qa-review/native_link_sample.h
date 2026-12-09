/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_NATIVE_LINK_SAMPLE_H
#define NF_NATIVE_LINK_SAMPLE_H
#include "netconfig.h"
#include "snapshot_profile.h"
#include <stddef.h>
#include <stdint.h>
#include <net/if.h>
typedef struct {
 char ap[6][IF_NAMESIZE];
 char station[IF_NAMESIZE];
} nf_wireless_map;
/* Narrow generated two-radio profile. These are reported runtime mappings,
 * not proof of SSID, loaded encryption, station association or DSA. */
int nf_wireless_map_parse(const char *,size_t,nf_uplink,int guest,nf_wireless_map *);
/* Reported config, not loaded encryption/key or hardware proof. */
int nf_wireless_map_parse_bound(const char *,size_t,nf_uplink,int guest,const nf_wireless_intent *,nf_wireless_map *);
int nf_wireless_links_sample(const nf_wireless_map *,nf_uplink,int guest,int64_t end);
/* Exactly one observed kernel PPPoE session on wan; separate PPP link
 * type/flags check. Not proof of pppd ownership or exact session binding. */
int nf_pppoe_session_parse(const char *,size_t,unsigned char out[10]);
int nf_pppoe_link_sample(int64_t end);
#endif
