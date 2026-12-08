#ifndef NETFLOW_LEDGER_H
#define NETFLOW_LEDGER_H
#include <sqlite3.h>
#include <stdint.h>
#include "billing.h"

typedef enum { NF_LEDGER_OK, NF_LEDGER_INVALID, NF_LEDGER_CONFLICT,
 NF_LEDGER_POLICY_REQUIRED, NF_LEDGER_DB_ERROR } nf_ledger_status;
typedef enum { NF_OVERDUE_UNSET, NF_OVERDUE_CARRY, NF_OVERDUE_SKIP } nf_overdue;
typedef struct {
 int64_t customer_id, amount_minor, undo_id, recorded_at;
 int months;
 nf_date today;
 nf_overdue policy;
 const char *key, *method, *reference;
} nf_ledger_request;
typedef struct { int64_t id, balance_minor; nf_date end; int replayed; } nf_ledger_result;
/* Trusted local caller only. Requires schema v2+; caller-owned write transaction uses a savepoint.
   Positive balance is due, negative is credit. Undo is a bookkeeping reversal, not a refund. */
nf_ledger_status nf_ledger_apply(sqlite3 *db, const nf_ledger_request *r, nf_ledger_result *out);
/* Trusted caller only, schema v5. Atomic expected-cycle comparison and
 * one-month zero-receipt charge; replay key stable across date changes.
 * Caller must authenticate/authorize and audit in the same transaction.
 * A replay returns historical result, not current authorization. */
nf_ledger_status nf_ledger_defer(sqlite3 *db,int64_t customer_id,nf_date expected,
                                nf_date today,int64_t now,const char *key,nf_ledger_result *out);
/* Read-only projection: FIFO allocation across all effective charges;
 * counts only explicit defer-v1 events, never inferred legacy months.
 * Returns DB_ERROR on oversized/inconsistent history; out unchanged on failure.
 * Trusted caller must separately authorize access and validate customer existence. */
typedef struct { int64_t balance_minor, unpaid_minor; int unpaid_periods, partial_periods; } nf_deferred_summary;
nf_ledger_status nf_ledger_deferred_summary(sqlite3 *db,int64_t customer_id,nf_deferred_summary *out);
/* Read-only quote for exactly one upcoming renewal during grace.
 * Requires a caller-owned SQLite transaction and a separately authenticated,
 * authorized customer identity. No endpoint or payment action is implied.
 * Positive posted balance is debt; negative balance is credit.
 * Result unchanged on failure; no implicit charge, renewal or receipt. */
typedef struct {
 int64_t monthly_minor, posted_balance_minor, deferred_minor, payable_minor;
 int unpaid_deferred_periods;
 nf_date cycle_end, grace_until, renewed_end;
} nf_grace_quote;
nf_ledger_status nf_ledger_grace_quote(sqlite3 *db,int64_t customer_id,nf_date today,nf_grace_quote *out);
#endif
