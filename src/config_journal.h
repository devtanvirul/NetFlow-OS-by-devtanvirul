#ifndef NF_CONFIG_JOURNAL_H
#define NF_CONFIG_JOURNAL_H
#include <stddef.h>
#include <stdint.h>
/* Single private config file transaction, not UCI multi-file restore. Caller
 * serializes with a private exclusive lock; directory must be private. */
int nf_journal_begin(int dir,const void *candidate,size_t len,int64_t deadline);
int nf_journal_confirm(int dir,int64_t now,int verified);
int nf_journal_recover(int dir);
/* Five existing private staged files in this order: network, wireless, firewall,
 * dhcp, opennds. Serialized caller required; no actual UCI commit or reload. */
#define NF_CONFIG_FILES 5
typedef struct {const void *data;size_t len;} nf_config_blob;
int nf_multi_begin(int dir,const nf_config_blob files[NF_CONFIG_FILES],int64_t deadline);
int nf_multi_confirm(int dir,int64_t now,int verified);
int nf_multi_recover(int dir);
/* Poll with the same monotonic timebase as begin. Return -1 on failure,
 * 0 if idle or pending before deadline, 1 if expired and restored.
 * Caller serializes and must still recover unconditionally at startup. */
int nf_multi_poll(int dir,int64_t now);
/* Inert cross-directory transaction primitives; caller must serialize all
 * writers and watchdog via a private journal lock and hold forwarding closed.
 * All five existing files must be owner-only regular files. Reload callback
 * must be bounded and return 1 only on success. No default native caller. */
typedef int (*nf_reload_fn)(void *ctx);
int nf_live_begin(int journal,int active,int candidate,int64_t deadline,nf_reload_fn reload,void *ctx);
int nf_live_recover(int journal,int active,nf_reload_fn reload,void *ctx);
int nf_live_poll(int journal,int active,int64_t now,nf_reload_fn reload,void *ctx);
int nf_live_confirm(int journal,int active,int64_t now,int verified,nf_reload_fn reload,void *ctx);
/* Bound variant: caller supplies a fresh 256-bit random lowercase hex ID.
 * Persist it atomically with deadline. Legacy confirmation cannot clear it.
 * verified must come from a trusted authenticated connectivity check; the
 * journal itself is not an authentication or network endpoint. */
#define NF_TX_ID_LEN 64
int nf_live_begin_bound(int journal,int active,int candidate,int64_t deadline,const char *id,nf_reload_fn reload,void *ctx);
int nf_live_confirm_bound(int journal,int active,int64_t now,int verified,const char *id,nf_reload_fn reload,void *ctx);
/* Same bound confirmation, but a mandatory live health callback executes
 * after exact snapshot comparison and before durable commit. A failed check
 * retains the pending marker. Callers must serialize and bound the check.
 * The clock must be checked by the callback if its work can cross expiry. */
int nf_live_confirm_bound_checked(int journal,int active,int64_t now,int verified,const char *id,nf_reload_fn reload,void *ctx,nf_reload_fn healthy,void *health_ctx);
/* Ownership is the hex digest of a previously authenticated session, not
 * its bearer token. The ID and owner are atomically persisted together.
 * Legacy confirmation cannot consume an owned marker; recovery can. */
int nf_live_begin_owned(int journal,int active,int candidate,int64_t deadline,const char *id,const char *owner,nf_reload_fn reload,void *ctx);
int nf_live_confirm_owned(int journal,int active,int64_t now,int verified,const char *id,const char *owner,nf_reload_fn reload,void *ctx);
/* Final decision callback runs after exact live snapshot comparison and
 * immediately before durable confirmation; deadline is the journal's
 * monotonic deadline. NULL owner is for the legacy bound lab fixture only. */
typedef int (*nf_decision_fn)(void *ctx,int64_t deadline);
/* Guarded publication checks before snapshots, marker, each live write and
 * reload, and after reload. On rejection after marker, recover independently
 * of the session. Caller must retain the forwarding guard until reconciliation. */
int nf_live_begin_owned_guarded(int journal,int active,int candidate,int64_t deadline,const char *id,const char *owner,nf_reload_fn reload,void *ctx,nf_decision_fn decision,void *decision_ctx);
/* Review adapter: explicit complete recovery handler on publication failure,
 * including failures before the pending marker. It must inspect the journal,
 * establish containment, restore/reload independently of the session and
 * leave pending intact on failure. Return value of begin remains failure.
 * Existing entry points retain their previous rollback behavior. */
int nf_live_begin_owned_guarded_recovery(int journal,int active,int candidate,int64_t deadline,const char *id,const char *owner,nf_reload_fn reload,void *ctx,nf_decision_fn decision,void *decision_ctx,nf_reload_fn recover,void *recover_ctx);
int nf_live_confirm_guarded(int journal,int active,int64_t now,const char *id,const char *owner,nf_reload_fn reload,void *ctx,nf_decision_fn decision,void *decision_ctx);
/* Terminal receipt: 0 none, 1 confirmed, 2 rolled back, -1 invalid or
 * directory sync failure. Positive results require a durable terminal rename.
 * Caller holds journal lock; acknowledge only after durable audit commit. */
int nf_live_receipt(int journal,char id[NF_TX_ID_LEN+1]);
int nf_live_receipt_ack(int journal,const char *id,int outcome);
/* Copy five regular owner-only inputs to a fresh private destination.
 * Caller owns cleanup (including partial snapshots), serialization and
 * validation of the copy; never publish from the original directory. */
int nf_stage_snapshot(int source,int dest);
/* Atomic bounded five-file generation in the private journal. Every reader
 * and writer holds the same exclusive journal flock. Source preparation is
 * exclusively owned or serialized; failed materialization is discarded.
 * Publication never applies live config. Cleanup removes only orphan temp. */
int nf_stage_generation_cleanup(int journal);
int nf_stage_generation_publish(int journal,int source);
int nf_stage_generation_snapshot(int journal,int dest);
/* Bound frame atomically includes owner digest and fresh generation ID.
 * Legacy APIs accept only NFG1; bound APIs accept only matching NFG2.
 * Caller holds the same journal lock and authenticates the owner. */
int nf_stage_generation_publish_bound(int journal,int source,const char *owner,const char *generation);
int nf_stage_generation_snapshot_bound(int journal,int dest,const char *owner,const char *generation);
/* Read-only exact byte-change classification. Return 1 and a possibly zero
 * mask on valid inputs; on any invalid input return 0 and clear mask.
 * Caller serializes all writers; candidate is exclusively owned/validated.
 * Pending scope reads durable prior/next snapshots, never live files.
 * These are planning helpers, not permission to apply a topology. */
enum {
 NF_CHANGE_NETWORK=1u<<0, NF_CHANGE_WIRELESS=1u<<1,
 NF_CHANGE_FIREWALL=1u<<2, NF_CHANGE_DHCP=1u<<3,
 NF_CHANGE_OPENNDS=1u<<4, NF_CHANGE_ALL=(1u<<5)-1u
};
int nf_live_change_scope(int active,int candidate,unsigned *mask);
int nf_live_pending_scope(int journal,unsigned *mask);
/* Exact prior/live equality while a valid pending marker still exists. */
int nf_live_prior_matches(int journal,int active);
int nf_live_next_matches(int journal,int active);
/* Review-only owned confirmation. Health failure or revoked session leaves
 * pending for independent recovery; expired deadline or exact-byte mismatch
 * invokes the explicit guarded recovery handler. No audit acknowledgement.
 * Decision must check current authenticated session and monotonic deadline.
 * Caller holds journal lock and establishes continuous containment. */
int nf_live_confirm_owned_review(int journal,int active,int64_t now,const char *id,const char *owner,nf_decision_fn decision,void *decision_ctx,nf_reload_fn healthy,void *health_ctx,nf_reload_fn recover,void *recover_ctx);
/* Initial native reload scope is firewall only. */
int nf_live_firewall_only(int active,int candidate);
int nf_live_firewall_recovery_scope(int journal);
/* Read-only binding to an owned pending transaction. Caller holds exclusive
 * journal lock throughout observation; no receipt sync or mutation.
 * Returns 1 only for exact active bytes and nonempty owned marker. No
 * expiry or activation authorization; prior recovery may occur after expiry. */
int nf_live_owned_pending_matches(int journal,int active,int next,unsigned *scope);
/* Caller owns journal lock. Callback receives selected network file bytes
 * only for the duration of the call; never retain/log them. Firewall-only.
 * Reject observed marker, prior/next or active replacement/mutation. */
typedef int (*nf_snapshot_visit_fn)(void *,const char *,size_t);
int nf_live_owned_pending_visit(int journal,int active,int next,nf_snapshot_visit_fn visit,void *ctx);
/* Both selected network/wireless buffers are wiped after the callback. */
typedef int (*nf_snapshot_pair_fn)(void *,const char *,size_t,const char *,size_t);
int nf_live_owned_pending_visit_pair(int journal,int active,int next,nf_snapshot_pair_fn pair,void *ctx);
/* Installed recovery: exact prior/next snapshot binding under caller lock
 * and established guard, only firewall may be rewritten. Unrelated or
 * unknown active changes leave pending intact. Legacy APIs unchanged. */
int nf_live_firewall_recover(int journal,int active,nf_reload_fn reload,void *ctx);
int nf_live_firewall_poll(int journal,int active,int64_t now,nf_reload_fn reload,void *ctx);
int nf_live_firewall_receipt_matches(int journal,int active,int outcome);
/* Installed terminal release obligation, separate from the audit receipt.
 * 0 absent, 1 confirmed, 2 rolled back, -1 unsafe/conflicting.
 * Caller holds exclusive journal lock; clear only after verified guard open. */
int nf_live_release_status(int d,char id[65]);
int nf_live_release_prepare(int d,int l,int outcome,const char *id);
int nf_live_release_matches(int d,int l,int outcome,const char *id);
int nf_live_release_clear(int d,int l,int outcome,const char *id);
#endif
