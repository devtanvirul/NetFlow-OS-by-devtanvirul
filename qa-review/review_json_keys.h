/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_REVIEW_JSON_KEYS_H
#define NF_REVIEW_JSON_KEYS_H
#include <json-c/json.h>
#include <ctype.h>
#include <stddef.h>
/* json-c replaces duplicate object members. Count lexical object keys
 * and compare with the parsed tree to reject overwritten members.
 * Reject escaped keys entirely in this narrow native JSON profile. */
static inline int lexical_keys(const char *s,size_t n,size_t *keys){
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
static inline int tree_keys(json_object *o,unsigned depth,size_t *keys){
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
#endif
