/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_SNAPSHOT_PROFILE_H
#define NF_SNAPSHOT_PROFILE_H
#include <stddef.h>
#include "netconfig.h"
typedef struct {nf_uplink mode;int guest;} nf_snapshot_profile;
/* Strict subset of committed UCI syntax for the generated fresh-install
 * network layout. Unsupported sections/options/escaping fail closed.
 * Profile is intent, not trusted live station/PPP/IPv6/bridge proof. */
int nf_snapshot_profile_parse(const char *,size_t,nf_snapshot_profile *);
/* Non-secret expected SSIDs and station radio only; compare keys in place. */
typedef struct {char ssid[4][33];int station_radio;int channel[2];} nf_wireless_intent;
int nf_wireless_intent_parse(const char *,size_t,nf_uplink,int guest,nf_wireless_intent *);
int nf_committed_offload_parse(const char *,size_t);
#endif
