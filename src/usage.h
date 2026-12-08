#ifndef NF_USAGE_H
#define NF_USAGE_H
#include <sqlite3.h>
#include <stdint.h>
#include <stddef.h>
typedef struct {int64_t customer_id,generation,sampled_at,up_bytes,down_bytes;} nf_sample;
/* Cumulative per-customer accepted-byte counters. Generation is a trusted
 * persistent monotonic ID; first sample of a new generation establishes baseline.
 * 1 accepted/replayed, 0 invalid/stale, -1 DB failure. */
int nf_usage_checkpoint(sqlite3 *db,const nf_sample *s);
int nf_usage_batch(sqlite3 *db,const nf_sample *samples,size_t count);
#endif
