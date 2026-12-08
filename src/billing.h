#ifndef NETFLOW_BILLING_H
#define NETFLOW_BILLING_H

typedef struct { int year, month, day; } nf_date;
typedef enum { NF_INVALID=-1, NF_PENDING, NF_BLOCKED, NF_FREE, NF_ACTIVE, NF_EXPIRED } nf_access;
typedef enum { NF_DEVICE_PENDING, NF_DEVICE_APPROVED, NF_DEVICE_BLOCKED } nf_device;
int nf_date_valid(nf_date d);
/* Return 1 on success, 0 on invalid input/range; output unchanged on failure. */
int nf_cycle_advance(nf_date end, int anchor, int months, nf_date *out);
int nf_effective_end(nf_date end, int extra_days, nf_date *out);
/* Inputs are local civil dates, not timestamps. End is exclusive. */
nf_access nf_access_state(nf_device device, int customer_blocked, int is_free,
                          nf_date today, nf_date end, int extra_days);
#endif
