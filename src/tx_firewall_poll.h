/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_TX_FIREWALL_POLL_H
#define NF_TX_FIREWALL_POLL_H
#include "config_journal.h"
/* Installed firewall-only recovery. Caller holds journal lock, has sampled
 * marker existence, and must keep guard closed on errors. Reestablish fixed
 * legacy guard before any possible expired-pending file restore, not only
 * after poll fails. No topology authorization or continuous containment claim.
 * Sample the clock AFTER the potentially blocking guard operation. */
static inline int nf_tx_firewall_poll(int j,int l,int pending,int64_t (*clock_s)(void),
 nf_reload_fn close_guard,nf_reload_fn reload,void *ctx){
 if(pending<0||pending>1||!clock_s||!close_guard||!reload)return -1;
 if(pending&&(!close_guard(ctx)||!nf_live_firewall_recovery_scope(j)))return -1;
 return nf_live_poll(j,l,clock_s(),reload,ctx);
}
#endif
