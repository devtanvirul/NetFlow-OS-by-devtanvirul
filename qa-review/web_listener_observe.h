/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_WEB_LISTENER_OBSERVE_H
#define NF_WEB_LISTENER_OBSERVE_H
#include <stdint.h>
#include <sys/types.h>
/* Review-only Linux kernel TCP listener observation, no socket connection,
 * command invocation or mutation. Ready requires exactly one listener at
 * each fixed approved IPv4 address/port and no other IPv4/IPv6 listener on
 * either port. Stopped requires neither port listening. Two matching
 * bounded observations; not atomic, not process ownership, TLS, HTTP,
 * firewall isolation or authenticated management reachability evidence.
 * Caller supplies absolute CLOCK_MONOTONIC millisecond deadline. */
int nf_web_listener_observe(int ready,int64_t end_ms);
/* Per-role sampled inode ownership, not global exclusivity. */
int nf_web_listener_owned(pid_t admin,pid_t portal,int64_t end_ms);
/* Stronger sampled visible task FD ownership; not continuous exclusivity. */
int nf_web_listener_exclusive(pid_t admin,pid_t portal,int64_t end_ms);
#endif
