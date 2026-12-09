/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_DHCP_IDENTITY_H
#define NF_DHCP_IDENTITY_H
#include <stdint.h>
#include <sys/types.h>
/* Review only. PID comes from trusted native service inventory, not HTTP
 * input or pidfile alone. Checks live pidfd, installed executable identity,
 * and current network namespace. Does not establish socket ownership,
 * procd ownership, configuration provenance, protocol or service readiness.
 * No mutation. Linux pidfd support mandatory; otherwise fail closed. */
int nf_dnsmasq_identity(pid_t pid,int64_t end_ms);
#endif
