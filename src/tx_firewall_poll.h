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
 if(pending&&!close_guard(ctx))return -1;
 return nf_live_firewall_poll(j,l,clock_s(),reload,ctx);
}
/* Terminal path: close before inspecting/acknowledging receipt, verify
 * exact active bytes and existing health check before durable audit/ack.
 * No receipt is an ordinary idle/startup path. Caller owns journal lock.
 * All error paths attempt to reclose; do not claim continuous containment.
 * Audit callback must commit durably before acknowledging the receipt. */
static inline int nf_tx_firewall_finish(int j,int l,nf_reload_fn close_guard,
 nf_reload_fn health,nf_reload_fn audit,nf_reload_fn open_guard,void *ctx){
 if(!close_guard||!health||!audit||!open_guard)return 0;
 if(close_guard(ctx)!=1)return 0;
 char id[NF_TX_ID_LEN+1];
 int receipt=nf_live_receipt(j,id);
 if(receipt<0||(receipt&&!nf_live_firewall_receipt_matches(j,l,receipt))||
    health(ctx)!=1||
    (receipt&&(!nf_live_firewall_receipt_matches(j,l,receipt)||audit(ctx)!=1))||
    nf_live_receipt(j,id)!=0||open_guard(ctx)!=1){
  (void)close_guard(ctx);return 0;
 }
 return 1;
}
#endif
