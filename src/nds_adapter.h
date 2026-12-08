#ifndef NF_NDS_ADAPTER_H
#define NF_NDS_ADAPTER_H
#include "enforce.h"
#define NF_NDS_MAX_CLIENTS 254
/* Pinned openNDS 11.2.0 JSON. Only exact bound MAC/IP with a remaining
 * lease is eligible. Snapshot and plan are private, not browser input. */
typedef struct {char mac[18],ip[16];int authenticated;} nf_nds_observed;
typedef struct {char mac[18];int authenticate;} nf_nds_action;
int nf_nds_parse(const char *json,size_t len,const char *gateway,nf_nds_observed *out,size_t cap,size_t *count);
int nf_nds_plan(const nf_binding *b,size_t n,const nf_nds_observed *c,size_t m,int elapsed,nf_nds_action *out,size_t cap,size_t *count);
#endif
