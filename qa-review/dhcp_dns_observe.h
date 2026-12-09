/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_DHCP_DNS_OBSERVE_H
#define NF_DHCP_DNS_OBSERVE_H
#include <stdint.h>
#include <sys/types.h>
/* Review only, narrow IPv4 lab profile. Require DNS UDP/TCP 53 bound
 * to each enabled local zone, optional IPv4 loopback, no wildcard/other
 * DNS or IPv6 DNS/DHCP server sockets. DHCPv4 UDP 67 commonly binds
 * wildcard; require one such socket, not a per-zone bind. This proves
 * socket inventory only, NOT interface policy, process ownership, actual
 * DHCP responses, DNS correctness, native OpenWrt or release readiness.
 * Other legitimate profiles remain unqualified. Read-only; two observations. */
int nf_dhcp_dns_bindings_observe(int guest,int64_t end_ms);
/* Require all accepted socket inodes held by the specified live PID
 * in this network namespace, two matching inventories and FD observations.
 * Does NOT prove executable identity, exclusive ownership, DHCP packets,
 * socket device binding or atomicity. Caller verifies daemon identity. */
int nf_dhcp_dns_owned_observe(pid_t pid,int guest,int64_t end_ms);
/* Stronger sampled visible task FD ownership; not continuous exclusivity. */
int nf_dhcp_dns_exclusive_observe(pid_t pid,int guest,int64_t end_ms);
#endif
