#ifndef NF_REFRESH_H
#define NF_REFRESH_H
#include "enforce.h"
#include "usage.h"
typedef struct { int64_t id; int down_kbps, up_kbps; } nf_installed;
typedef struct { char ip[16]; int64_t observed_at; } nf_observation;
/* Installed inventory is trusted and includes inactive sets. Refresh never creates
 * or destroys counters. A new customer/rate change requires a separate staged build. */
int nf_refresh_render(FILE *out,const nf_installed *installed,size_t ni,const nf_binding *bindings,size_t nb,int elapsed);
int nf_bindings(const nf_grant *grants,size_t ng,const nf_observation *obs,size_t no,const char *gateway,unsigned prefix,int64_t now,nf_resolver resolve,void *ctx,nf_binding *out,size_t cap,size_t *count);
/* Parse trusted nft -j list counters table inet nf_guard output; exact expected
 * up/down pairs. No external process or kernel operation here. */
int nf_counter_samples(const char *json,size_t len,const nf_installed *installed,size_t ni,int64_t generation,int64_t now,nf_sample *out);
/* Single reconciliation tick. Caller serializes ticks and supplies validated
 * kernel inventory, generation and trusted snapshot time. Sink must atomically
 * apply the complete batch or reject it; this module does not run nft. */
typedef int (*nf_batch_sink)(FILE *batch,void *ctx);
typedef int (*nf_binding_sink)(const nf_binding *bindings,size_t count,void *ctx);
int nf_policy_tick_bound(sqlite3 *db,const nf_installed *p,size_t n,const nf_observation *obs,size_t m,const char *gateway,unsigned prefix,int64_t now,int elapsed,nf_resolver resolve,void *resolver_ctx,nf_batch_sink sink,void *sink_ctx,nf_binding_sink bound);
int nf_tick(sqlite3 *db,const nf_installed *p,size_t n,const nf_observation *obs,size_t m,const char *gateway,unsigned prefix,int64_t now,int elapsed,nf_resolver resolve,void *resolver_ctx,const char *counter_json,size_t json_len,int64_t generation,nf_batch_sink sink,void *sink_ctx);
int nf_policy_tick(sqlite3 *db,const nf_installed *p,size_t n,const nf_observation *obs,size_t m,const char *gateway,unsigned prefix,int64_t now,int elapsed,nf_resolver resolve,void *resolver_ctx,nf_batch_sink sink,void *sink_ctx);
#endif
