/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "network_policy_review.h"
#include "netifd_wan_review.h"
#include "review_json_keys.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
static json_object *get(json_object *o,const char *k,enum json_type type){
 json_object *v=NULL;
 return json_object_object_get_ex(o,k,&v)&&json_object_is_type(v,type)?v:NULL;
}
static int eq(json_object *o,const char *k,const char *s){
 json_object *v=get(o,k,json_type_string);
 return v&&(size_t)json_object_get_string_len(v)==strlen(s)&&!strcmp(json_object_get_string(v),s);
}
static int boolean(json_object *o,const char *k,int n){
 json_object *v=get(o,k,json_type_boolean);return v&&json_object_get_boolean(v)==n;
}
static int absent(json_object *o,const char *k){
 json_object *v=NULL;return !json_object_object_get_ex(o,k,&v);
}
static int empty(json_object *o,const char *k){
 json_object *v=get(o,k,json_type_array);return v&&!json_object_array_length(v);
}
static int static_address(json_object *o,const char *device,const char *addr,int prefix){
 if(!eq(o,"proto","static")||!eq(o,"device",device)||!eq(o,"l3_device",device)||!empty(o,"route"))return 0;
 json_object *a=get(o,"ipv4-address",json_type_array);
 if(!a||json_object_array_length(a)!=1)return 0;
 json_object *v=json_object_array_get_idx(a,0);
 if(!json_object_is_type(v,json_type_object)||!eq(v,"address",addr)||!absent(v,"ptpaddress"))return 0;
 json_object *m=get(v,"mask",json_type_int);
 return m&&json_object_get_int64(m)==prefix;
}
int nf_network_inventory_parse(const char *data,size_t len,int guest){
 if(!data||!len||len>65536||memchr(data,0,len)||(guest!=0&&guest!=1))return 0;
 size_t lex=0,parsed=0;if(!lexical_keys(data,len,&lex))return 0;
 struct json_tokener *tok=json_tokener_new_ex(16);if(!tok)return 0;
 json_tokener_set_flags(tok,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
 json_object *root=json_tokener_parse_ex(tok,data,(int)len),*rows;
 unsigned mask=0;int ok=0;
 if(!root||json_tokener_get_error(tok)!=json_tokener_success||json_tokener_get_parse_end(tok)!=len||
    !json_object_is_type(root,json_type_object)||json_object_object_length(root)!=1||
    !tree_keys(root,0,&parsed)||parsed!=lex||!(rows=get(root,"interface",json_type_array))||
    json_object_array_length(rows)!=(size_t)(4+guest))goto done;
 const char *const names[]={"loopback","wan","lan","subscriber","guest"};
 const char *const devices[]={"lo","wan","br-lan","br-subscriber","br-guest"};
 const char *const addresses[]={"127.0.0.1",NULL,"192.168.1.1","10.77.30.1","10.77.31.1"};
 for(size_t i=0;i<json_object_array_length(rows);i++){
  json_object *o=json_object_array_get_idx(rows,i);
  if(!json_object_is_type(o,json_type_object))goto done;
  unsigned j=0;while(j<5&&!eq(o,"interface",names[j]))j++;
  if(j>=4u+(unsigned)guest||(mask&(1u<<j))||
     !boolean(o,"up",1)||!boolean(o,"available",1)||!boolean(o,"pending",0)||
     !boolean(o,"dynamic",0)||!absent(o,"errors")||!absent(o,"jail")||
     !absent(o,"jail_device")||!absent(o,"ip4table")||!absent(o,"ip6table")||
     !empty(o,"ipv6-address")||!empty(o,"ipv6-prefix")||!empty(o,"ipv6-prefix-assignment"))goto done;
  json_object *inactive=get(o,"inactive",json_type_object);
  if(!inactive||!empty(inactive,"ipv4-address")||!empty(inactive,"ipv6-address")||!empty(inactive,"route"))goto done;
  if(j==1){
   const char *p=json_object_to_json_string_ext(o,JSON_C_TO_STRING_PLAIN);nf_netifd_wan w;
   if(!p||!nf_netifd_wan_parse(p,strlen(p),guest,&w))goto done;
  }else if(!static_address(o,devices[j],addresses[j],j==0?8:24))goto done;
  mask|=1u<<j;
 }
 ok=mask==(guest?31u:15u);
 done:if(root)json_object_put(root);json_tokener_free(tok);return ok;
}
/* Successful fixed "uci -q show firewall" output. Require one anonymous
 * defaults section and exact explicit settings, not fallback defaults.
 * Other firewall sections are independently reviewed, never logged. */
int nf_offload_config_parse(const char *data,size_t len){
 if(!data||!len||len>65536||memchr(data,0,len))return 0;
 unsigned count=0,mask=0,defaults=0;
 const char *const names[]={"firewall.@defaults[0].flow_offloading=",
  "firewall.@defaults[0].flow_offloading_hw=","firewall.@defaults[0].auto_includes="};
 const char *const values[]={"'0'","'0'","'1'"};
 const char *p=data,*end=data+len;
 while(p<end){
  const char *nl=memchr(p,'\n',(size_t)(end-p));
  if(!nl||++count>4096||nl==p||(size_t)(nl-p)>4096||strncmp(p,"firewall.",9))return 0;
  const char *eqp=memchr(p,'=',(size_t)(nl-p));
  if(!eqp||eqp<p+9)return 0;
  size_t keylen=(size_t)(eqp-p),vlen=(size_t)(nl-eqp-1);
  if(vlen==8&&!memcmp(eqp+1,"defaults",8)&&!memchr(p+9,'.',keylen-9)){
   if(++defaults!=1||keylen!=strlen("firewall.@defaults[0]")||memcmp(p,"firewall.@defaults[0]",keylen))return 0;
  }
  for(unsigned j=0;j<3;j++){
   size_t n=strlen(names[j]);
   if((size_t)(nl-p)>=n&&!memcmp(p,names[j],n)){
    if((mask&(1u<<j))||(size_t)(nl-p)!=n+3||memcmp(p+n,values[j],3))return 0;
    mask|=1u<<j;
   }
  }
  p=nl+1;
 }
 return defaults==1&&mask==7;
}
static int before(int64_t end){
 struct timespec t;
 return !clock_gettime(CLOCK_MONOTONIC,&t)&&(int64_t)t.tv_sec*1000+t.tv_nsec/1000000<end;
}
static int zero_forwarding(const char *path,int64_t end){
 if(!before(end))return 0;
 FILE *f=fopen(path,"r");if(!f)return 0;
 int ok=fgetc(f)=='0'&&fgetc(f)=='\n'&&fgetc(f)==EOF&&!ferror(f)&&before(end);
 fclose(f);return ok;
}
static int ipv6_addresses(int64_t end){
 FILE *f=fopen("/proc/net/if_inet6","r");if(!f)return 0;
 char line[256];unsigned count=0;int ok=0;
 while(fgets(line,sizeof line,f)){
  char addr[33],name[16];unsigned idx,prefix,scope,flags;int used=0;
  if(++count>256||!before(end)||!strchr(line,'\n')||
     sscanf(line,"%32[0-9a-f] %x %x %x %x %15s%n",addr,&idx,&prefix,&scope,&flags,name,&used)!=6||
     strlen(addr)!=32||used<=0||strcmp(line+used,"\n")||!idx||prefix>128)goto done;
  if(!strcmp(addr,"00000000000000000000000000000001")){
   if(strcmp(name,"lo")||prefix!=128||scope!=0x10)goto done;
  }else if(strncmp(addr,"fe80",4)||prefix!=64||scope!=0x20)goto done;
 }
 ok=feof(f)&&!ferror(f)&&before(end);
 done:fclose(f);return ok;
}
int nf_ipv6_kernel_observe(int64_t end){
 /* No sysctl mutation. IPv6-off entirely is unqualified if proc state
  * cannot be read. Scope only global addresses and all/default forwarding. */
 for(unsigned j=0;j<2;j++){
  if(!zero_forwarding("/proc/sys/net/ipv6/conf/all/forwarding",end)||
     !zero_forwarding("/proc/sys/net/ipv6/conf/default/forwarding",end)||
     !ipv6_addresses(end))return 0;
 }
 return before(end);
}
