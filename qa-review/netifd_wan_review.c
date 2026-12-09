/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "netifd_wan_review.h"
#include "review_json_keys.h"
#include "netconfig.h"
#include <arpa/inet.h>
#include <stdint.h>
#include <string.h>
static json_object *get(json_object *o,const char *key,enum json_type type){
 json_object *v=NULL;
 return json_object_object_get_ex(o,key,&v)&&json_object_is_type(v,type)?v:NULL;
}
static int eq(json_object *o,const char *k,const char *value){
 json_object *v=get(o,k,json_type_string);
 return v&&(size_t)json_object_get_string_len(v)==strlen(value)&&!strcmp(json_object_get_string(v),value);
}
static int boolean(json_object *o,const char *k,int n){
 json_object *v=get(o,k,json_type_boolean);return v&&json_object_get_boolean(v)==n;
}
static int number(json_object *o,const char *k,unsigned low,unsigned high,unsigned *out){
 json_object *v=get(o,k,json_type_int);
 if(!v)return 0;
 int64_t n=json_object_get_int64(v);
 if(n<low||n>high)return 0;
 *out=(unsigned)n;return 1;
}
static int ipv4(json_object *o,const char *k,char out[16]){
 json_object *v=get(o,k,json_type_string);struct in_addr a;
 if(!v)return 0;
 const char *p=json_object_get_string(v);size_t n=(size_t)json_object_get_string_len(v);
 if(!n||n>15||strlen(p)!=n||inet_pton(AF_INET,p,&a)!=1)return 0;
 uint32_t h=ntohl(a.s_addr);
 if((h>>24)==0||(h>>24)==127||(h>>24)>=224||(h>>16)==0xa9fe)return 0;
 return inet_ntop(AF_INET,&a,out,16)!=NULL;
}
static int absent(json_object *o,const char *k){
 json_object *v=NULL;return !json_object_object_get_ex(o,k,&v);
}
int nf_netifd_wan_parse(const char *data,size_t len,int guest,nf_netifd_wan *out){
 if(!out)return 0;
 memset(out,0,sizeof *out);
 if(!data||!len||len>65536||memchr(data,0,len)||(guest!=0&&guest!=1))return 0;
 size_t lex=0,parsed=0;
 if(!lexical_keys(data,len,&lex))return 0;
 struct json_tokener *tok=json_tokener_new_ex(16);
 if(!tok)return 0;
 json_tokener_set_flags(tok,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
 json_object *root=json_tokener_parse_ex(tok,data,(int)len),*addresses,*routes,*meta,*addr,*route;
 nf_netifd_wan w={0};unsigned mask=0;int ok=0;
 if(!root||json_tokener_get_error(tok)!=json_tokener_success||json_tokener_get_parse_end(tok)!=len||
    !json_object_is_type(root,json_type_object)||!tree_keys(root,0,&parsed)||parsed!=lex||
    !boolean(root,"up",1)||!boolean(root,"pending",0)||!boolean(root,"available",1)||
    !boolean(root,"dynamic",0)||!eq(root,"proto","dhcp")||!eq(root,"device","wan")||
    !eq(root,"l3_device","wan")||!absent(root,"errors")||!absent(root,"jail")||
    !absent(root,"jail_device")||!absent(root,"ip4table"))goto done;
 addresses=get(root,"ipv4-address",json_type_array);
 routes=get(root,"route",json_type_array);meta=get(root,"data",json_type_object);
 if(!addresses||!routes||!meta||json_object_array_length(addresses)!=1||
    json_object_array_length(routes)!=1)goto done;
 addr=json_object_array_get_idx(addresses,0);route=json_object_array_get_idx(routes,0);
 if(!json_object_is_type(addr,json_type_object)||!json_object_is_type(route,json_type_object)||
    !absent(addr,"ptpaddress")||!ipv4(addr,"address",w.local)||!number(addr,"mask",1,32,&w.prefix)||
    !eq(route,"target","0.0.0.0")||!number(route,"mask",0,0,&mask)||
    !ipv4(route,"nexthop",w.gateway)||!absent(route,"table")||!absent(route,"type")||
    !ipv4(meta,"dhcpserver",w.server)||!number(meta,"leasetime",1,UINT32_MAX,&w.lease)||
    nf_config_check_uplink_ipv4(w.local,(int)w.prefix,w.gateway,guest)!=NF_UPLINK_IPV4_CLEAR)goto done;
 /* The pinned DHCP script passes leased source IP in the route. */
 char source[20];int n=snprintf(source,sizeof source,"%s/32",w.local);
 if(n<=0||(size_t)n>=sizeof source||
    (!eq(route,"source",source)&&!eq(route,"source","0.0.0.0/0")))goto done;
 *out=w;ok=1;
 done:if(root)json_object_put(root);json_tokener_free(tok);return ok;
}
