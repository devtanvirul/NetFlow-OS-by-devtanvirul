#ifndef NF_USAGE_BUFFER_H
#define NF_USAGE_BUFFER_H
#include "usage.h"
/* Caller owns storage, fixed inventory and generation for the runtime lifetime. */
typedef struct {nf_sample *latest;size_t count;int initialized,dirty;int64_t last_flush_ms;} nf_usage_buffer;
int nf_buffer_sample(nf_usage_buffer *b,sqlite3 *db,const nf_sample *samples,size_t n,int64_t mono_ms,int64_t interval_ms);
int nf_buffer_flush(nf_usage_buffer *b,sqlite3 *db);
#endif
