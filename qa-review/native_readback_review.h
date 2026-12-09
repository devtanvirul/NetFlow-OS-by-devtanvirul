/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_NATIVE_READBACK_REVIEW_H
#define NF_NATIVE_READBACK_REVIEW_H
#include <stdint.h>
#include "nft_guard_review.h"
#include "service_inventory_review.h"
#include "web_service_review.h"
#include "uplink_observation.h"
/* Review-only fixed readback adapters. Successful command capture is
 * necessary but not sufficient. Caller supplies trusted namespace and
 * absolute monotonic deadline. No mutation, guard-open, or raw output API.
 * Unregistered service is not proof of absence; PID needs independent
 * identity and socket ownership checks. */
int nf_native_guard_observe(nf_nft_guard_inventory *out,int64_t end_ms);
nf_service_inventory_state nf_native_service_pid(nf_service_name service,pid_t *pid,int64_t end_ms);
int nf_native_nds_control_ready(int64_t end_ms);
/* Requires quarantine AND exact approved empty-heartbeat post-reload
 * fw4 policy in one complete snapshot. Not a running-heartbeat profile. */
int nf_native_fw4_postreload_observe(int64_t end_ms);
/* Exact prefix and empty heartbeat only; does not prove containment. */
int nf_native_fw4_policy_observe(int64_t end_ms);
int nf_native_tx_guard_observe(int require_fw4,int64_t end_ms);
/* Compare two netifd status captures with validated kernel WAN topology.
 * Still requires independently qualified live DHCP client/lease freshness. */
int nf_native_wired_status(int guest,int64_t end_ms);
nf_service_inventory_state nf_native_web_inventory(nf_web_pids *out,int64_t end_ms);
/* Inventory, identity, listener ownership and absence; not TLS or CGI proof. */
int nf_native_web_status(int ready,int64_t end_ms);
/* Narrow IPv4-only policy readbacks; never alter UCI or sysctls. */
int nf_native_offload_config(int64_t end_ms);
int nf_native_network_profile(int guest,int64_t end_ms);
int nf_native_dhcp_policy(int guest,int64_t end_ms);
/* Additional-mode read-only evidence; not used for activation until
 * actual PPP/radio, DHCP/odhcpd and full policy gates are qualified. */
int nf_native_mode_uplink_observe(nf_uplink mode,const char *device,int guest,int64_t end_ms);
int nf_native_mode_network_observe(nf_uplink mode,const char *device,int guest,int64_t end_ms);
int nf_native_mode_dhcp_policy(nf_uplink mode,int guest,int64_t end_ms);
/* Sampled network/pool/bridge evidence only. Not activation permission. */
int nf_native_mode_policy_observe(nf_uplink mode,const char *device,int guest,
 const nf_bridge_member *members,unsigned count,int64_t end_ms);
/* Packaged diagnostic-only sampled providers, never activation authority. */
#ifdef NF_NATIVE_READBACK_DIAGNOSTIC
#include "snapshot_profile.h"
int nf_native_topology_sample(nf_uplink mode,int guest,const nf_wireless_intent *intent,int64_t end);
int nf_native_dns_sample(nf_uplink mode,int guest,int64_t end);
int nf_native_nds_sample(int64_t end);
#endif
#endif
