/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "service_inventory_review.h"
#include <json-c/json.h>
#include <ctype.h>
#include <limits.h>
#include <string.h>
/* json-c replaces duplicate object members. Count lexical object keys
 * and compare with the parsed tree to reject overwritten members.
 * Reject escaped keys entirely in this narrow native JSON profile. */
static int lexical_keys(const char *s,size_t n,size_t *keys){
 *keys=0;
 for(size_t i=0;i<n;i++){
  if(s[i]!='"')continue;
  int escaped=0;
  size_t j=i+1;
  for(;j<n;j++){
   if(s[j]=='\\'){
    escaped=1;
    if(++j>=n)return 0;
   }else if(s[j]=='"')break;
  }
  if(j>=n)return 0;
  size_t k=j+1;
  while(k<n&&isspace((unsigned char)s[k]))k++;
  if(k<n&&s[k]==':'){
   if(escaped||++*keys>4096)return 0;
  }
  i=j;
 }
 return 1;
}
static int tree_keys(json_object *o,unsigned depth,size_t *keys){
 if(depth>16)return 0;
 if(!o)return 1;
 if(json_object_is_type(o,json_type_object)){
  json_object_object_foreach(o,key,val){
   (void)key;
   if(++*keys>4096||!tree_keys(val,depth+1,keys))return 0;
  }
 }else if(json_object_is_type(o,json_type_array)){
  size_t n=json_object_array_length(o);
  if(n>4096)return 0;
  for(size_t i=0;i<n;i++)if(!tree_keys(json_object_array_get_idx(o,i),depth+1,keys))return 0;
 }
 return 1;
}
nf_service_inventory_state nf_service_inventory_parse(nf_service_name service,const char *text,size_t len,pid_t *pid){
 if(!pid)return NF_SERVICE_UNKNOWN;
 *pid=0;
 const char *name=service==NF_SERVICE_DNSMASQ?"dnsmasq":service==NF_SERVICE_OPENNDS?"opennds":NULL;
 if(!name||!text||!len||len>65536||memchr(text,0,len))return NF_SERVICE_UNKNOWN;
 size_t lexical=0,parsed=0;
 if(!lexical_keys(text,len,&lexical))return NF_SERVICE_UNKNOWN;
 struct json_tokener *tok=json_tokener_new_ex(16);
 if(!tok)return NF_SERVICE_UNKNOWN;
 json_tokener_set_flags(tok,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
 json_object *root=json_tokener_parse_ex(tok,text,(int)len),*svc=NULL,*instances=NULL;
 nf_service_inventory_state state=NF_SERVICE_UNKNOWN;
 if(!root||json_tokener_get_error(tok)!=json_tokener_success||
    json_tokener_get_parse_end(tok)!=len||!json_object_is_type(root,json_type_object)||
    !tree_keys(root,0,&parsed)||parsed!=lexical)goto done;
 if(!json_object_object_length(root)){state=NF_SERVICE_UNREGISTERED;goto done;}
 if(json_object_object_length(root)!=1||!json_object_object_get_ex(root,name,&svc)||
    !json_object_is_type(svc,json_type_object)||!json_object_object_get_ex(svc,"instances",&instances)||
    !json_object_is_type(instances,json_type_object)||json_object_object_length(instances)!=1)goto done;
 json_object_object_foreach(instances,key,instance){
  json_object *running=NULL,*p=NULL;
  if(!key[0]||!json_object_is_type(instance,json_type_object)||
     !json_object_object_get_ex(instance,"running",&running)||
     !json_object_is_type(running,json_type_boolean)||!json_object_get_boolean(running)||
     !json_object_object_get_ex(instance,"pid",&p)||!json_object_is_type(p,json_type_int))goto done;
  int64_t v=json_object_get_int64(p);
  if(v<=1||v>INT_MAX)goto done;
  *pid=(pid_t)v;state=NF_SERVICE_RUNNING;
 }
 done:if(root)json_object_put(root);json_tokener_free(tok);return state;
}
