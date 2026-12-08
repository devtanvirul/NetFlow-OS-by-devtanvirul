#ifndef NF_ENFORCE_H
#define NF_ENFORCE_H
#include "network.h"
#include <stdio.h>
/* Candidate IPv4 adapter: bindings must come from trusted LAN observation. */
typedef struct { nf_grant grant; char ip[16]; } nf_binding;
/* Render an atomic, dedicated-table nft batch. Never executes it.
 * Full rebuild resets counters. Read/checkpoint counters before rebuilding. */
int nf_nft_render(FILE *out,const char *wan,const char *gateway,
                  const nf_binding *bindings,size_t count);
typedef struct { char mac[18]; int authenticated; } nf_nds_client;
/* invoke receives only literal auth/deauth and validated MAC. Deauth first. */
typedef int (*nf_nds_invoke)(const char *verb,const char *mac,void *ctx);
int nf_nds_sync(const nf_grant *grants,size_t count,const nf_nds_client *clients,
                size_t clients_count,nf_nds_invoke invoke,void *ctx);
#endif
