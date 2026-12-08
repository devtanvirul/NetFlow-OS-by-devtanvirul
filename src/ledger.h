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
#endif
