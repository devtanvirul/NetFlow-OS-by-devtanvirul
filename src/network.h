#ifndef NF_NETWORK_H
#define NF_NETWORK_H
#include <sqlite3.h>
#include <stdint.h>
#include <stddef.h>
#include "billing.h"
#define NF_MAX_GRANTS 4096
#define NF_PENDING_CAP 1024
#define NF_LEASE_SECONDS 30
/* A MAC is network identity, NOT cryptographic authentication. */
typedef enum { NF_NET_ERROR=-1, NF_NET_UNKNOWN=0, NF_NET_PENDING, NF_NET_BLOCKED, NF_NET_FREE, NF_NET_ACTIVE, NF_NET_EXPIRED, NF_NET_RANDOM_MAC } nf_net_state;
typedef struct { char mac[18]; int64_t customer_id; int down_kbps,up_kbps,lease_seconds; } nf_grant;
/* Resolver must use trusted socket peer address, not HTTP headers or body. */
typedef int (*nf_resolver)(const char *peer,char mac[18],void *ctx);
int nf_mac_normalize(const char *s,char out[18]);
int nf_kernel_resolve(const char *peer,char mac[18],void *ctx);
/* ctx is unused; fixed subscriber bridge. 1=observed; 0=unverified; -1=error. */
/* request=0 read-only status, request=1 register unknown MAC only; no PII. */
nf_net_state nf_portal(sqlite3 *db,nf_resolver resolver,void *ctx,const char *peer,int request,int64_t now);
/* Optional date is the exclusive grace cutoff, zero otherwise. Existing access policy is unchanged. */
nf_net_state nf_portal_info(sqlite3 *db,nf_resolver resolver,void *ctx,const char *peer,int request,int64_t now,nf_date *grace_until);
/* Only a trusted observed, globally administered unknown MAC is returned for display.
   Locally administered unknown peers cannot self-register; existing records are unchanged. */
nf_net_state nf_portal_observed(sqlite3 *db,nf_resolver resolver,void *ctx,const char *peer,int request,int64_t now,nf_date *grace_until,char observed_mac[18]);
/* Sink must atomically replace ONLY subscriber grants. On failure revoke all or
   allow previous short leases to expire. No network commands in this module. */
typedef int (*nf_replace)(const nf_grant *grants,size_t count,void *ctx);
int nf_reconcile(sqlite3 *db,int64_t now,nf_replace replace,void *ctx);
#endif
