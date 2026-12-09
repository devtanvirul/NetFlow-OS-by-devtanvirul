/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "nft_guard_review.h"
#include "review_json_keys.h"
#include <string.h>
static int eq(json_object *o,const char *k,const char *v){
 json_object *x=NULL;
 return json_object_object_get_ex(o,k,&x)&&json_object_is_type(x,json_type_string)&&
  (size_t)json_object_get_string_len(x)==strlen(v)&&!strcmp(json_object_get_string(x),v);
}
static int num(json_object *o,const char *k,int v){
 json_object *x=NULL;
 return json_object_object_get_ex(o,k,&x)&&json_object_is_type(x,json_type_int)&&json_object_get_int64(x)==v;
}
static int keys(json_object *o,const char *const *allowed,size_t n){
 json_object_object_foreach(o,k,v){
  (void)v;size_t i=0;for(;i<n;i++)if(!strcmp(k,allowed[i]))break;
  if(i==n)return 0;
 }
 return 1;
}
static int is_guard(json_object *o,const char *field){
 if(eq(o,field,"nf_topology_guard"))return eq(o,"family","inet")?1:-1;
 if(eq(o,field,"nf_topology_guard_l2"))return eq(o,"family","bridge")?2:-1;
 return 0;
}
int nf_nft_guard_parse(const char *text,size_t len,nf_nft_guard_inventory *out){
 if(!out)return 0;
 out->nds_present=0;
 if(!text||!len||len>262144||memchr(text,0,len))return 0;
 size_t lexical=0,parsed=0;
 if(!lexical_keys(text,len,&lexical))return 0;
 struct json_tokener *t=json_tokener_new_ex(16);
 if(!t)return 0;
 json_tokener_set_flags(t,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
 json_object *root=json_tokener_parse_ex(t,text,(int)len),*rows=NULL;
 unsigned tables=0,chains=0,meta=0,nds=0;int ok=0;
 if(!root||json_tokener_get_error(t)!=json_tokener_success||json_tokener_get_parse_end(t)!=len||
    !json_object_is_type(root,json_type_object)||json_object_object_length(root)!=1||
    !tree_keys(root,0,&parsed)||parsed!=lexical||
    !json_object_object_get_ex(root,"nftables",&rows)||!json_object_is_type(rows,json_type_array))goto done;
 for(size_t i=0;i<json_object_array_length(rows);i++){
  json_object *row=json_object_array_get_idx(rows,i);
  if(!json_object_is_type(row,json_type_object)||json_object_object_length(row)!=1)goto done;
  json_object_object_foreach(row,kind,o){
   if(!json_object_is_type(o,json_type_object))goto done;
   if(!strcmp(kind,"metainfo")){
    if(i||meta++||!num(o,"json_schema_version",1))goto done;
    continue;
   }
   if(!strcmp(kind,"flowtable"))goto done;
   if(!strcmp(kind,"table")){
    int g=is_guard(o,"name");
    if(g<0)goto done;
    if(g){
     const char *const allowed[]={"family","name","handle"};
     if((tables&(unsigned)g)||!keys(o,allowed,3))goto done;
     tables|=(unsigned)g;
    }
    if(eq(o,"family","inet")&&eq(o,"name","nds_filter")&&nds++)goto done;
    continue;
   }
   int g=is_guard(o,"table");
   if(g<0)goto done;
   if(g){
    const char *const allowed[]={"family","table","name","handle","type","hook","prio","policy"};
    if(strcmp(kind,"chain")||(chains&(unsigned)g)||!keys(o,allowed,8)||
       !eq(o,"name","forward")||!eq(o,"type","filter")||!eq(o,"hook","forward")||
       !num(o,"prio",-30)||!eq(o,"policy","drop"))goto done;
    chains|=(unsigned)g;
   }
  }
 }
 if(meta==1&&tables==3&&chains==3){out->nds_present=(int)nds;ok=1;}
 done:if(root)json_object_put(root);json_tokener_free(t);return ok;
}
