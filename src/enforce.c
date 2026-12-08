#include "enforce.h"
#include <arpa/inet.h>
#include <inttypes.h>
#include <string.h>
#include <stdarg.h>
static int emit(FILE *f,const char *fmt,...){va_list a;va_start(a,fmt);int n=vfprintf(f,fmt,a);va_end(a);return n>=0;}
static int canonical_mac(const char m[18]){char b[18];return m[17]==0&&nf_mac_normalize(m,b)&&!strcmp(m,b);}
static int grant_ok(const nf_grant *g){return canonical_mac(g->mac)&&g->customer_id>0&&g->down_kbps>=0&&g->down_kbps<=10000000&&g->up_kbps>=0&&g->up_kbps<=10000000&&g->lease_seconds>0&&g->lease_seconds<=NF_LEASE_SECONDS;}
static int ip_ok(const char *s){struct in_addr a;char b[16];if(!s||inet_pton(AF_INET,s,&a)!=1||!inet_ntop(AF_INET,&a,b,sizeof b)||strcmp(s,b))return 0;uint32_t x=ntohl(a.s_addr);return (x>>24)>0&&(x>>24)!=127&&(x>>24)<224;}
static int wan_ok(const char *s){/* provisional allowlist, extend using verified UCI mapping */return s&&(!strcmp(s,"wan")||!strcmp(s,"pppoe-wan"));}
#define E(...) do {if(!emit(out,__VA_ARGS__))return 0;}while(0)
int nf_nft_render(FILE *out,const char *wan,const char *gateway,const nf_binding *b,size_t n){
 if(!out||!wan_ok(wan)||!ip_ok(gateway)||n>NF_MAX_GRANTS||(n&&!b))return 0;
 for(size_t i=0;i<n;i++){
  if(b[i].ip[15]!=0||!ip_ok(b[i].ip)||!strcmp(b[i].ip,gateway)||!grant_ok(&b[i].grant))return 0;
  for(size_t j=0;j<i;j++){
   if(!strcmp(b[i].ip,b[j].ip)||!strcmp(b[i].grant.mac,b[j].grant.mac))return 0;
   if(b[i].grant.customer_id==b[j].grant.customer_id&&(b[i].grant.up_kbps!=b[j].grant.up_kbps||b[i].grant.down_kbps!=b[j].grant.down_kbps))return 0;
  }
 }
 E("# NetFlow candidate: IPv4 only; never apply on production router\n"
   "destroy table inet nf_guard\nadd table inet nf_guard\n"
   "add chain inet nf_guard input { type filter hook input priority -5; policy accept; }\n"
   "add chain inet nf_guard forward { type filter hook forward priority -5; policy accept; }\n"
   "add chain inet nf_guard upload\nadd chain inet nf_guard download\n"
   "add rule inet nf_guard input iifname \"br-subscriber\" udp sport 68 udp dport 67 accept\n");
 E("add rule inet nf_guard input iifname \"br-subscriber\" ip daddr %s udp dport 53 accept\n",gateway);
 E("add rule inet nf_guard input iifname \"br-subscriber\" ip daddr %s tcp dport { 53, 2050, 8080 } accept\n",gateway);
 E("add rule inet nf_guard input iifname \"br-subscriber\" drop\n"
   "add rule inet nf_guard forward iifname \"br-subscriber\" ct state invalid drop\n"
   "add rule inet nf_guard forward oifname \"br-subscriber\" ct state invalid drop\n");
 E("add rule inet nf_guard forward iifname \"br-subscriber\" oifname \"%s\" jump upload\n",wan);
 E("add rule inet nf_guard forward iifname \"%s\" oifname \"br-subscriber\" ct state { established, related } jump download\n",wan);
 E("add rule inet nf_guard forward iifname \"br-subscriber\" drop\nadd rule inet nf_guard forward oifname \"br-subscriber\" drop\n");
 for(size_t i=0;i<n;i++){
  int64_t id=b[i].grant.customer_id;int first=1;
  for(size_t j=0;j<i;j++)if(b[j].grant.customer_id==id){first=0;break;}
  if(!first)continue;
  E("add set inet nf_guard u_%"PRId64" { type ether_addr . ipv4_addr; flags timeout; }\n",id);
  E("add set inet nf_guard d_%"PRId64" { type ipv4_addr; flags timeout; }\n",id);
  E("add chain inet nf_guard cu_%"PRId64"\nadd chain inet nf_guard cd_%"PRId64"\n",id,id);
  E("add counter inet nf_guard up_%"PRId64"\nadd counter inet nf_guard down_%"PRId64"\n",id,id);
  E("add rule inet nf_guard upload ether saddr . ip saddr @u_%"PRId64" jump cu_%"PRId64"\n",id,id);
  E("add rule inet nf_guard download ip daddr @d_%"PRId64" jump cd_%"PRId64"\n",id,id);
  if(b[i].grant.up_kbps)E("add rule inet nf_guard cu_%"PRId64" limit rate over %"PRId64" bytes/second burst 16384 bytes drop\n",id,(int64_t)b[i].grant.up_kbps*125);
  if(b[i].grant.down_kbps)E("add rule inet nf_guard cd_%"PRId64" limit rate over %"PRId64" bytes/second burst 16384 bytes drop\n",id,(int64_t)b[i].grant.down_kbps*125);
  E("add rule inet nf_guard cu_%"PRId64" counter name up_%"PRId64" accept\n",id,id);
  E("add rule inet nf_guard cd_%"PRId64" counter name down_%"PRId64" accept\n",id,id);
 }
 for(size_t i=0;i<n;i++){
  const nf_grant *g=&b[i].grant;
  E("add element inet nf_guard u_%"PRId64" { %s . %s timeout %ds }\n",g->customer_id,g->mac,b[i].ip,g->lease_seconds);
  E("add element inet nf_guard d_%"PRId64" { %s timeout %ds }\n",g->customer_id,b[i].ip,g->lease_seconds);
 }
 E("add rule inet nf_guard upload drop\nadd rule inet nf_guard download drop\n"
   "destroy table bridge nf_l2\nadd table bridge nf_l2\n"
   "add chain bridge nf_l2 forward { type filter hook forward priority -5; policy accept; }\n"
   "add rule bridge nf_l2 forward meta ibrname \"br-subscriber\" drop\n"
   "add rule bridge nf_l2 forward meta obrname \"br-subscriber\" drop\n");
 return !ferror(out);
}
static int allowed(const nf_grant *g,size_t n,const char *mac){for(size_t i=0;i<n;i++)if(!strcmp(g[i].mac,mac))return 1;return 0;}
int nf_nds_sync(const nf_grant *g,size_t n,const nf_nds_client *c,size_t m,nf_nds_invoke invoke,void *ctx){
 if(!invoke||n>NF_MAX_GRANTS||m>NF_MAX_GRANTS||(n&&!g)||(m&&!c))return 0;
 for(size_t i=0;i<n;i++)if(!grant_ok(&g[i]))return 0;
 for(size_t i=0;i<m;i++){if(!canonical_mac(c[i].mac)||(c[i].authenticated!=0&&c[i].authenticated!=1))return 0;for(size_t j=0;j<i;j++)if(!strcmp(c[i].mac,c[j].mac))return 0;}
 for(size_t i=0;i<m;i++)if(c[i].authenticated&&!allowed(g,n,c[i].mac)&&!invoke("deauth",c[i].mac,ctx))return 0;
 for(size_t i=0;i<m;i++)if(!c[i].authenticated&&allowed(g,n,c[i].mac)&&!invoke("auth",c[i].mac,ctx))return 0;
 return 1;
}
