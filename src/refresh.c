#include "refresh.h"
#include <arpa/inet.h>
#include <inttypes.h>
#include <json-c/json.h>
#include <stdlib.h>
#include <string.h>
static int ipv4(const char *s,uint32_t *v){struct in_addr a;char buf[16];if(!s||inet_pton(AF_INET,s,&a)!=1||!inet_ntop(AF_INET,&a,buf,sizeof buf)||strcmp(buf,s))return 0;*v=ntohl(a.s_addr);return (*v>>24)>0&&(*v>>24)!=127&&(*v>>24)<224;}
static int macok(const char m[18]){char b[18];return m[17]==0&&nf_mac_normalize(m,b)&&!strcmp(m,b);}
static int gok(const nf_grant *g){return macok(g->mac)&&g->customer_id>0&&g->lease_seconds>0&&g->lease_seconds<=30&&g->down_kbps>=0&&g->down_kbps<=10000000&&g->up_kbps>=0&&g->up_kbps<=10000000;}
static int inventory(const nf_installed *p,size_t n){if(n>NF_MAX_GRANTS||(n&&!p))return 0;for(size_t i=0;i<n;i++){if(p[i].id<=0||p[i].up_kbps<0||p[i].up_kbps>10000000||p[i].down_kbps<0||p[i].down_kbps>10000000)return 0;for(size_t j=0;j<i;j++)if(p[i].id==p[j].id)return 0;}return 1;}
int nf_refresh_render(FILE *out,const nf_installed *p,size_t n,const nf_binding *b,size_t m,int elapsed){
 if(!out||!inventory(p,n)||m>NF_MAX_GRANTS||(m&&!b)||elapsed<0)return 0;
 for(size_t i=0;i<m;i++){uint32_t ip;if(b[i].ip[15]||!ipv4(b[i].ip,&ip)||!gok(&b[i].grant))return 0;size_t j=0;while(j<n&&p[j].id!=b[i].grant.customer_id)j++;if(j==n||p[j].up_kbps!=b[i].grant.up_kbps||p[j].down_kbps!=b[i].grant.down_kbps)return 0;for(j=0;j<i;j++)if(!strcmp(b[j].ip,b[i].ip)||!strcmp(b[j].grant.mac,b[i].grant.mac))return 0;}
 for(size_t i=0;i<n;i++)if(fprintf(out,"flush set inet nf_guard u_%"PRId64"\nflush set inet nf_guard d_%"PRId64"\n",p[i].id,p[i].id)<0)return 0;
 for(size_t i=0;i<m;i++){const nf_grant *g=&b[i].grant;if(elapsed>=g->lease_seconds)continue;int t=g->lease_seconds-elapsed;if(fprintf(out,"add element inet nf_guard u_%"PRId64" { %s . %s timeout %ds }\nadd element inet nf_guard d_%"PRId64" { %s timeout %ds }\n",g->customer_id,g->mac,b[i].ip,t,g->customer_id,b[i].ip,t)<0)return 0;}
 return !ferror(out);
}
int nf_bindings(const nf_grant *g,size_t n,const nf_observation *obs,size_t m,const char *gateway,unsigned prefix,int64_t now,nf_resolver resolve,void *ctx,nf_binding *out,size_t cap,size_t *count){
 uint32_t gw;if(!count||!resolve||!ipv4(gateway,&gw)||prefix<8||prefix>30||now<1577836800||n>NF_MAX_GRANTS||m>NF_MAX_GRANTS||(n&&!g)||(m&&!obs)||(cap&&!out))return 0;
 uint32_t mask=UINT32_MAX<<(32-prefix),net=gw&mask;if(gw==net||gw==(net|~mask))return 0;
 for(size_t i=0;i<n;i++){if(!gok(&g[i]))return 0;for(size_t j=0;j<i;j++)if(!strcmp(g[i].mac,g[j].mac))return 0;}
 size_t k=0;for(size_t i=0;i<m;i++){uint32_t ip;if(obs[i].ip[15]||!ipv4(obs[i].ip,&ip)||(ip&mask)!=net||ip==gw||ip==net||ip==(net|~mask)||obs[i].observed_at>now||obs[i].observed_at<now-10)continue;
 char mac[18]={0};int rc=resolve(obs[i].ip,mac,ctx);if(rc<0)return 0;if(rc!=1)continue;if(!macok(mac))return 0;
 size_t j=0;while(j<n&&strcmp(g[j].mac,mac))j++;if(j==n)continue;
 for(size_t l=0;l<k;l++)if(!strcmp(out[l].ip,obs[i].ip)||!strcmp(out[l].grant.mac,mac))return 0;
 if(k==cap)return 0;
 out[k].grant=g[j];memcpy(out[k].ip,obs[i].ip,16);k++;
 }*count=k;return 1;
}
static int strfield(json_object *o,const char *key,const char **v){json_object *x;if(!json_object_object_get_ex(o,key,&x)||!json_object_is_type(x,json_type_string))return 0;*v=json_object_get_string(x);return strlen(*v)==(size_t)json_object_get_string_len(x);}
int nf_counter_samples(const char *text,size_t len,const nf_installed *p,size_t n,int64_t gen,int64_t now,nf_sample *out){
 if(!text||!len||len>4194304||memchr(text,0,len)||!inventory(p,n)||(n&&!out)||gen<=0||now<1577836800)return 0;
 struct json_tokener *t=json_tokener_new_ex(16);if(!t)return 0;json_tokener_set_flags(t,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);json_object *root=json_tokener_parse_ex(t,text,(int)len),*a=NULL;int ok=0;unsigned char *seen=calloc(n?n:1,1);
 if(!seen||json_tokener_get_error(t)!=json_tokener_success||json_tokener_get_parse_end(t)!=len||!root||!json_object_object_get_ex(root,"nftables",&a)||!json_object_is_type(a,json_type_array))goto done;
 if(json_object_array_length(a)>2*n+2)goto done;
 for(size_t i=0;i<n;i++)out[i]=(nf_sample){p[i].id,gen,now,0,0};
 for(size_t i=0;i<json_object_array_length(a);i++){json_object *o=json_object_array_get_idx(a,i),*c,*v;const char *family,*table,*name;if(json_object_object_get_ex(o,"metainfo",&v))continue;
 if(!json_object_object_get_ex(o,"counter",&c)||!strfield(c,"family",&family)||strcmp(family,"inet")||!strfield(c,"table",&table)||strcmp(table,"nf_guard")||!strfield(c,"name",&name)||!json_object_object_get_ex(c,"bytes",&v)||!json_object_is_type(v,json_type_int))goto done;
 int64_t bytes=json_object_get_int64(v);if(bytes<0||bytes>9000000000000000LL)goto done;size_t j;int bit=0;for(j=0;j<n;j++){char b[32];snprintf(b,sizeof b,"up_%"PRId64,p[j].id);if(!strcmp(name,b)){bit=1;break;}snprintf(b,sizeof b,"down_%"PRId64,p[j].id);if(!strcmp(name,b)){bit=2;break;}}
 if(j==n||(seen[j]&bit))goto done;
 seen[j]|=(unsigned char)bit;if(bit==1)out[j].up_bytes=bytes;else out[j].down_bytes=bytes;
 }for(size_t i=0;i<n;i++)if(seen[i]!=3)goto done;ok=1;
 done:free(seen);if(root)json_object_put(root);json_tokener_free(t);return ok;
}
struct tick_ctx {const nf_installed *p;size_t n;const nf_observation *obs;size_t m;const char *gateway;unsigned prefix;int64_t now;int elapsed;nf_resolver resolve;void *resolver_ctx;nf_batch_sink sink;void *sink_ctx;nf_binding_sink bound;};
static int send_batch(struct tick_ctx *c,const nf_binding *b,size_t n){FILE *f=tmpfile();if(!f)return 0;int ok=nf_refresh_render(f,c->p,c->n,b,n,c->elapsed)&&!fflush(f)&&!fseek(f,0,SEEK_SET)&&c->sink(f,c->sink_ctx)==1;fclose(f);if(ok&&c->bound)ok=c->bound(b,n,c->sink_ctx)==1;return ok;}
static int tick_replace(const nf_grant *g,size_t n,void *ctx){struct tick_ctx *c=ctx;if(!n)return send_batch(c,NULL,0);nf_binding *b=calloc(n,sizeof *b);size_t k=0;int ok=b&&nf_bindings(g,n,c->obs,c->m,c->gateway,c->prefix,c->now,c->resolve,c->resolver_ctx,b,n,&k)&&send_batch(c,b,k);free(b);return ok;}
int nf_policy_tick_bound(sqlite3 *db,const nf_installed *p,size_t n,const nf_observation *obs,size_t m,const char *gateway,unsigned prefix,int64_t now,int elapsed,nf_resolver resolve,void *resolver_ctx,nf_batch_sink sink,void *sink_ctx,nf_binding_sink bound){
 if(!sink||!inventory(p,n))return 0;
 struct tick_ctx c={p,n,obs,m,gateway,prefix,now,elapsed,resolve,resolver_ctx,sink,sink_ctx,bound};
 return nf_reconcile(db,now,tick_replace,&c);
}
int nf_policy_tick(sqlite3 *db,const nf_installed *p,size_t n,const nf_observation *obs,size_t m,const char *gateway,unsigned prefix,int64_t now,int elapsed,nf_resolver resolve,void *resolver_ctx,nf_batch_sink sink,void *sink_ctx){return nf_policy_tick_bound(db,p,n,obs,m,gateway,prefix,now,elapsed,resolve,resolver_ctx,sink,sink_ctx,NULL);}
int nf_tick(sqlite3 *db,const nf_installed *p,size_t n,const nf_observation *obs,size_t m,const char *gateway,unsigned prefix,int64_t now,int elapsed,nf_resolver resolve,void *resolver_ctx,const char *counter_json,size_t json_len,int64_t generation,nf_batch_sink sink,void *sink_ctx){
 if(!sink||!inventory(p,n))return 0;
 struct tick_ctx c={p,n,obs,m,gateway,prefix,now,elapsed,resolve,resolver_ctx,sink,sink_ctx,NULL};
 nf_sample *samples=calloc(n?n:1,sizeof *samples);int ok=samples&&nf_counter_samples(counter_json,json_len,p,n,generation,now,samples);
 if(ok)ok=nf_usage_batch(db,samples,n)==1;
 free(samples);if(!ok){send_batch(&c,NULL,0);return 0;}return nf_reconcile(db,now,tick_replace,&c);
}
