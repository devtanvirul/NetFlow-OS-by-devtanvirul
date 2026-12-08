#include "nds_adapter.h"
#include <json-c/json.h>
#include <arpa/inet.h>
#include <string.h>
#include <stdlib.h>
static int strfield(json_object *o,const char *k,const char **v){
 json_object *x;if(!json_object_is_type(o,json_type_object)||!json_object_object_get_ex(o,k,&x)||!json_object_is_type(x,json_type_string))return 0;
 *v=json_object_get_string(x);return strlen(*v)==(size_t)json_object_get_string_len(x);
}
static int macok(const char *m){char b[18];return nf_mac_normalize(m,b)&&!strcmp(m,b);}
static int ipok(const char *ip){struct in_addr a;char b[16];return inet_pton(AF_INET,ip,&a)==1&&inet_ntop(AF_INET,&a,b,sizeof b)&&!strcmp(ip,b);}
int nf_nds_parse(const char *text,size_t len,const char *gateway,nf_nds_observed *out,size_t cap,size_t *count){
 if(!count)return 0;
 *count=0;
 if(!text||!len||len>1048576||memchr(text,0,len)||!gateway||!ipok(gateway)||cap>NF_NDS_MAX_CLIENTS||(cap&&!out))return 0;
 char gw[24];int z=snprintf(gw,sizeof gw,"%s:2050",gateway);if(z<0||(size_t)z>=sizeof gw)return 0;
 struct json_tokener *t=json_tokener_new_ex(16);if(!t)return 0;
 json_tokener_set_flags(t,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
 json_object *root=json_tokener_parse_ex(t,text,(int)len),*clients=NULL,*extra=NULL;int ok=0;size_t k=0;
 const char *size;
 if(!root||json_tokener_get_error(t)!=json_tokener_success||json_tokener_get_parse_end(t)!=len||!strfield(root,"client_list_length",&size)||!json_object_object_get_ex(root,"clients",&clients)||!json_object_is_type(clients,json_type_object))goto done;
 /* No trusted-MAC/preemptive bypass lists allowed in this candidate. */
 if(json_object_object_get_ex(root,"trusted",&extra)||json_object_object_get_ex(root,"trusted_list_length",&extra))goto done;
 if(json_object_object_length(root)!=2||!strlen(size)||strlen(size)>3||strspn(size,"0123456789")!=strlen(size))goto done;
 size_t n=(size_t)strtoul(size,NULL,10);
 if(n>cap||n!=(size_t)json_object_object_length(clients))goto done;
 json_object_object_foreach(clients,key,row){
  const char *mac,*ip,*state,*addr,*version;
  if(!strfield(row,"mac",&mac)||!macok(mac)||strcmp(key,mac)||!strfield(row,"ip",&ip)||!ipok(ip)||!strfield(row,"state",&state)||!strfield(row,"gatewayaddress",&addr)||strcmp(addr,gw)||!strfield(row,"version",&version)||strcmp(version,"11.2.0"))goto done;
  int auth=!strcmp(state,"Authenticated");if(!auth&&strcmp(state,"Preauthenticated"))goto done;
  for(size_t i=0;i<k;i++)if(!strcmp(out[i].mac,mac)||!strcmp(out[i].ip,ip))goto done;
  memset(&out[k],0,sizeof out[k]);memcpy(out[k].mac,mac,18);strcpy(out[k].ip,ip);out[k].authenticated=auth;k++;
 }
 *count=k;ok=1;
 done:if(root)json_object_put(root);json_tokener_free(t);return ok;
}
static int eligible(const nf_binding *b,size_t n,const nf_nds_observed *c,int elapsed){
 for(size_t i=0;i<n;i++)if(b[i].grant.lease_seconds>elapsed&&!strcmp(b[i].grant.mac,c->mac)&&!strcmp(b[i].ip,c->ip))return 1;
 return 0;
}
int nf_nds_plan(const nf_binding *b,size_t n,const nf_nds_observed *c,size_t m,int elapsed,nf_nds_action *out,size_t cap,size_t *count){
 if(!count)return 0;
 *count=0;
 if(n>NF_NDS_MAX_CLIENTS||m>NF_NDS_MAX_CLIENTS||cap>NF_NDS_MAX_CLIENTS||(n&&!b)||(m&&!c)||(cap&&!out)||elapsed<0)return 0;
 for(size_t i=0;i<n;i++){
  if(b[i].grant.mac[17]||b[i].ip[15]||!macok(b[i].grant.mac)||!ipok(b[i].ip)||b[i].grant.lease_seconds<1||b[i].grant.lease_seconds>30)return 0;
  for(size_t j=0;j<i;j++)if(!strcmp(b[i].grant.mac,b[j].grant.mac)||!strcmp(b[i].ip,b[j].ip))return 0;
 }
 for(size_t i=0;i<m;i++){
  if(c[i].mac[17]||c[i].ip[15]||!macok(c[i].mac)||!ipok(c[i].ip)||(c[i].authenticated!=0&&c[i].authenticated!=1))return 0;
  for(size_t j=0;j<i;j++)if(!strcmp(c[i].mac,c[j].mac)||!strcmp(c[i].ip,c[j].ip))return 0;
 }
 size_t k=0;
 /* All revocations precede authorizations. Limit mutations in caller. */
 for(int auth=0;auth<=1;auth++)for(size_t i=0;i<m;i++)if(c[i].authenticated!=auth&&eligible(b,n,&c[i],elapsed)==auth){
  if(k==cap)return 0;
  memcpy(out[k].mac,c[i].mac,18);out[k++].authenticate=auth;
 }
 *count=k;return 1;
}
