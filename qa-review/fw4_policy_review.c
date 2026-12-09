/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "fw4_policy_review.h"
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
static int allowed(json_object *o,const char *const *names,size_t n){
 json_object_object_foreach(o,k,v){
  (void)v;size_t i=0;for(;i<n;i++)if(!strcmp(k,names[i]))break;
  if(i==n)return 0;
 }
 return 1;
}
static int same_expr(json_object *rule,const char *want){
 json_object *expr=NULL,*expected=NULL;
 if(!json_object_object_get_ex(rule,"expr",&expr)||!json_object_is_type(expr,json_type_array))return 0;
 expected=json_tokener_parse(want);
 int ok=expected&&json_object_equal(expr,expected);
 if(expected)json_object_put(expected);
 return ok;
}
#define M(IF,OP,VAL) "{\"match\":{\"op\":\"" OP "\",\"left\":{\"meta\":{\"key\":\"" IF "\"}},\"right\":\"" VAL "\"}}"
#define PORT(P) "{\"match\":{\"op\":\"==\",\"left\":{\"payload\":{\"protocol\":\"tcp\",\"field\":\"dport\"}},\"right\":" P "}}"
#define IP(F,VAL) "{\"match\":{\"op\":\"!=\",\"left\":{\"payload\":{\"protocol\":\"ip\",\"field\":\"" F "\"}},\"right\":" VAL "}}"
#define DROP "{\"drop\":null}"
#define PREFIX(A) "{\"prefix\":{\"addr\":\"" A "\",\"len\":24}}"
static const char *const input[]={
 "[" M("iifname","!=","br-lan") "," PORT("443") "," DROP "]",
 "[" M("iifname","==","br-lan") "," M("nfproto","==","ipv6") "," PORT("443") "," DROP "]",
 "[" M("iifname","==","br-lan") "," IP("daddr","\"192.168.1.1\"") "," PORT("443") "," DROP "]",
 "[" M("iifname","==","br-lan") "," IP("saddr",PREFIX("192.168.1.0")) "," PORT("443") "," DROP "]",
 "[" M("iifname","!=","br-subscriber") "," PORT("8080") "," DROP "]",
 "[" M("iifname","==","br-subscriber") "," M("nfproto","==","ipv6") "," PORT("8080") "," DROP "]",
 "[" M("iifname","==","br-subscriber") "," IP("daddr","\"10.77.30.1\"") "," PORT("8080") "," DROP "]",
 "[" M("iifname","==","br-subscriber") "," IP("saddr",PREFIX("10.77.30.0")) "," PORT("8080") "," DROP "]"
};
static const char *const forward[]={
 "[" M("iifname","==","br-subscriber") "," M("nfproto","==","ipv6") "," DROP "]",
 "[" M("oifname","==","br-subscriber") "," M("nfproto","==","ipv6") "," DROP "]",
 "[" M("iifname","==","br-guest") "," M("oifname","==","br-lan") "," M("nfproto","==","ipv6") "," DROP "]",
 "[" M("iifname","==","br-lan") "," M("oifname","==","br-guest") "," M("nfproto","==","ipv6") "," DROP "]",
 "[" M("iifname","==","br-subscriber") "," M("iifname","!=","@nf_alive") "," DROP "]",
 "[" M("oifname","==","br-subscriber") "," M("oifname","!=","@nf_alive") "," DROP "]"
};
static int heartbeat(json_object *o,int runtime){
 const char *const names[]={"family","table","name","handle","type","flags","elem"};
 json_object *flags=NULL,*elem=NULL,*flag=NULL;
 if(!allowed(o,names,7)||!eq(o,"type","ifname")||
    !json_object_object_get_ex(o,"flags",&flags)||!json_object_is_type(flags,json_type_array)||
    json_object_array_length(flags)!=1)return 0;
 flag=json_object_array_get_idx(flags,0);
 if(!json_object_is_type(flag,json_type_string)||strcmp(json_object_get_string(flag),"timeout")||
    json_object_get_string_len(flag)!=7)return 0;
 if(!json_object_object_get_ex(o,"elem",&elem))return 1;
 if(!json_object_is_type(elem,json_type_array))return 0;
 size_t n=json_object_array_length(elem);
 if(!n)return 1;
 if(!runtime||n!=1)return 0;
 json_object *entry=json_object_array_get_idx(elem,0),*e=NULL,*timeout=NULL,*expires=NULL;
 if(!json_object_is_type(entry,json_type_object)||json_object_object_length(entry)!=1||
    !json_object_object_get_ex(entry,"elem",&e)||!json_object_is_type(e,json_type_object))return 0;
 const char *const fields[]={"val","timeout","expires"};
 if(!allowed(e,fields,3)||!eq(e,"val","br-subscriber")||
    !json_object_object_get_ex(e,"timeout",&timeout)||!json_object_is_type(timeout,json_type_int)||
    !json_object_object_get_ex(e,"expires",&expires)||!json_object_is_type(expires,json_type_int))return 0;
 int64_t t=json_object_get_int64(timeout),x=json_object_get_int64(expires);
 return t>0&&t<=12&&x>=0&&x<=t;
}
static int fw4_parse(const char *text,size_t len,int runtime){
 if(!text||!len||len>262144||memchr(text,0,len))return 0;
 size_t lex=0,parsed=0;
 if(!lexical_keys(text,len,&lex))return 0;
 struct json_tokener *tok=json_tokener_new_ex(16);
 if(!tok)return 0;
 json_tokener_set_flags(tok,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
 json_object *root=json_tokener_parse_ex(tok,text,(int)len),*rows=NULL;
 unsigned meta=0,table=0,set=0,chains=0,ni=0,nf=0;int ok=0;
 if(!root||json_tokener_get_error(tok)!=json_tokener_success||json_tokener_get_parse_end(tok)!=len||
    !json_object_is_type(root,json_type_object)||json_object_object_length(root)!=1||
    !tree_keys(root,0,&parsed)||parsed!=lex||
    !json_object_object_get_ex(root,"nftables",&rows)||!json_object_is_type(rows,json_type_array))goto done;
 for(size_t i=0;i<json_object_array_length(rows);i++){
  json_object *row=json_object_array_get_idx(rows,i);
  if(!json_object_is_type(row,json_type_object)||json_object_object_length(row)!=1)goto done;
  json_object_object_foreach(row,kind,o){
   if(!json_object_is_type(o,json_type_object))goto done;
   if(!strcmp(kind,"metainfo")){if(i||meta++||!num(o,"json_schema_version",1))goto done;continue;}
   if(!strcmp(kind,"flowtable"))goto done;
   if(!strcmp(kind,"table")&&eq(o,"family","inet")&&eq(o,"name","fw4")){
    const char *const names[]={"family","name","handle"};
    if(table++||!allowed(o,names,3))goto done;
    continue;
   }
   if(!eq(o,"family","inet")||!eq(o,"table","fw4"))continue;
   if(eq(o,"name","nf_alive")){
    if(strcmp(kind,"set")||set++||!heartbeat(o,runtime))goto done;
    continue;
   }
   if(!strcmp(kind,"chain")){
    unsigned bit=eq(o,"name","input")?1: eq(o,"name","forward")?2:0;
    if(bit){
     const char *const names[]={"family","table","name","handle","type","hook","prio","policy"};
     if((chains&bit)||!allowed(o,names,8)||!eq(o,"type","filter")||
        !eq(o,"hook",bit==1?"input":"forward")||!num(o,"prio",0)||
        (!eq(o,"policy","accept")&&!eq(o,"policy","drop")))goto done;
     chains|=bit;
    }
   }else if(!strcmp(kind,"rule")){
    const char *const names[]={"family","table","chain","handle","expr","comment"};
    if(eq(o,"chain","input")&&ni<8){
     if(!(chains&1)||!allowed(o,names,6)||!same_expr(o,input[ni++]))goto done;
    }else if(eq(o,"chain","forward")&&nf<sizeof forward/sizeof forward[0]){
     if(!(chains&2)||!allowed(o,names,6)||!same_expr(o,forward[nf++]))goto done;
    }
   }
  }
 }
 ok=meta==1&&table==1&&set==1&&chains==3&&ni==8&&nf==sizeof forward/sizeof forward[0];
 done:if(root)json_object_put(root);json_tokener_free(tok);return ok;
}

int nf_fw4_policy_parse(const char *text,size_t len){return fw4_parse(text,len,0);}
/* Runtime uses a bounded inet fw4 table snapshot, not a full ruleset.
 * Only the single short-lived expected heartbeat is allowed. */
int nf_fw4_runtime_policy_parse(const char *text,size_t len){return fw4_parse(text,len,1);}

/* Fixed installed transaction guard (not the all-topology guard).
 * Counters vary at runtime; exact rule expressions and chain metadata do not. */
static int tx_guard_kind(json_object *o,const char *field){
 if(eq(o,field,"nf_tx_guard"))return eq(o,"family","inet")?1:-1;
 if(eq(o,field,"nf_tx_guard_l2"))return eq(o,"family","bridge")?2:-1;
 return 0;
}
static int guard_rule(json_object *o,unsigned g,unsigned index){
 const char *const names[]={"family","table","chain","handle","expr"};
 json_object *e=NULL,*want=NULL,*ctr=NULL,*packets=NULL,*bytes=NULL;
 if(!allowed(o,names,5)||!eq(o,"chain","forward")||
    !json_object_object_get_ex(o,"expr",&e)||!json_object_is_type(e,json_type_array)||
    json_object_array_length(e)!=3)return 0;
 const char *const matches[]={M("iifname","==","br-subscriber"),M("oifname","==","br-subscriber"),
                              M("ibrname","==","br-subscriber"),M("obrname","==","br-subscriber")};
 want=json_tokener_parse(matches[(g==2?2:0)+index]);
 int ok=want&&json_object_equal(want,json_object_array_get_idx(e,0));
 if(want)json_object_put(want);
 if(!ok)return 0;
 json_object *middle=json_object_array_get_idx(e,1),*last=json_object_array_get_idx(e,2),*drop=NULL;
 return json_object_is_type(middle,json_type_object)&&json_object_object_length(middle)==1&&
  json_object_object_get_ex(middle,"counter",&ctr)&&json_object_is_type(ctr,json_type_object)&&
  json_object_object_length(ctr)==2&&json_object_object_get_ex(ctr,"packets",&packets)&&
  json_object_object_get_ex(ctr,"bytes",&bytes)&&json_object_is_type(packets,json_type_int)&&
  json_object_is_type(bytes,json_type_int)&&json_object_get_int64(packets)>=0&&json_object_get_int64(bytes)>=0&&
  json_object_is_type(last,json_type_object)&&json_object_object_length(last)==1&&
  json_object_object_get_ex(last,"drop",&drop)&&drop==NULL;
}
int nf_tx_guard_policy_parse(const char *text,size_t len){
 if(!text||!len||len>262144||memchr(text,0,len))return 0;
 size_t lex=0,parsed=0;if(!lexical_keys(text,len,&lex))return 0;
 struct json_tokener *tok=json_tokener_new_ex(16);if(!tok)return 0;
 json_tokener_set_flags(tok,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
 json_object *root=json_tokener_parse_ex(tok,text,(int)len),*rows=NULL;
 unsigned meta=0,tables=0,chains=0,rules[2]={0};int ok=0;
 if(!root||json_tokener_get_error(tok)!=json_tokener_success||json_tokener_get_parse_end(tok)!=len||
    !json_object_is_type(root,json_type_object)||json_object_object_length(root)!=1||
    !tree_keys(root,0,&parsed)||parsed!=lex||!json_object_object_get_ex(root,"nftables",&rows)||
    !json_object_is_type(rows,json_type_array))goto done;
 for(size_t i=0;i<json_object_array_length(rows);i++){
  json_object *row=json_object_array_get_idx(rows,i);
  if(!json_object_is_type(row,json_type_object)||json_object_object_length(row)!=1)goto done;
  json_object_object_foreach(row,kind,o){
   if(!json_object_is_type(o,json_type_object))goto done;
   if(!strcmp(kind,"metainfo")){if(i||meta++||!num(o,"json_schema_version",1))goto done;continue;}
   if(!strcmp(kind,"flowtable"))goto done;
   int g=tx_guard_kind(o,!strcmp(kind,"table")?"name":"table");
   if(g<0)goto done;
   if(!g)continue;
   unsigned bit=(unsigned)g,idx=bit-1;
   if(!strcmp(kind,"table")){
    const char *const names[]={"family","name","handle"};
    if((tables&bit)||!allowed(o,names,3))goto done;
    tables|=bit;
   }else if(!strcmp(kind,"chain")){
    const char *const names[]={"family","table","name","handle","type","hook","prio","policy"};
    if(!(tables&bit)||(chains&bit)||!allowed(o,names,8)||!eq(o,"name","forward")||
       !eq(o,"type","filter")||!eq(o,"hook","forward")||!num(o,"prio",-20)||!eq(o,"policy","accept"))goto done;
    chains|=bit;
   }else if(!strcmp(kind,"rule")){
    if(!(chains&bit)||rules[idx]>=2||!guard_rule(o,bit,rules[idx]))goto done;
    rules[idx]++;
   }else goto done;
  }
 }
 ok=meta==1&&tables==3&&chains==3&&rules[0]==2&&rules[1]==2;
 done:if(root)json_object_put(root);json_tokener_free(tok);return ok;
}

/* Exact narrow runtime guard samples; no per-customer set/counter dump.
 * The fixed L2 table is fully enumerated. The L3 forward chain is sampled
 * independently of its dynamic upload/download chains. */
#define CT(OP,VALUE) "{\"match\":{\"op\":\"" OP "\",\"left\":{\"ct\":{\"key\":\"state\"}},\"right\":" VALUE "}}"
#define JUMP(TARGET) "{\"jump\":{\"target\":\"" TARGET "\"}}"
static int runtime_forward_rule(json_object *o,unsigned i,const char *wan){
 const char *const w[]={
  "[" M("iifname","==","br-subscriber") "," CT("==","\"invalid\"") "," DROP "]",
  "[" M("oifname","==","br-subscriber") "," CT("==","\"invalid\"") "," DROP "]",
  "[" M("iifname","==","br-subscriber") "," M("oifname","==","wan") "," JUMP("upload") "]",
  "[" M("iifname","==","wan") "," M("oifname","==","br-subscriber") "," CT("in","{\"set\":[\"established\",\"related\"]}") "," JUMP("download") "]",
  "[" M("iifname","==","br-subscriber") "," DROP "]",
  "[" M("oifname","==","br-subscriber") "," DROP "]"};
 const char *const ppp[]={
  "[" M("iifname","==","br-subscriber") "," M("oifname","==","pppoe-wan") "," JUMP("upload") "]",
  "[" M("iifname","==","pppoe-wan") "," M("oifname","==","br-subscriber") "," CT("in","{\"set\":[\"established\",\"related\"]}") "," JUMP("download") "]"};
 if(i>=6)return 0;
 /* nft conntrack bitmask output can use membership, even for one
  * state. Accept only exact invalid state with the same interface and
  * terminal drop, not new/related/other masks or inverted matches. */
 if(i<2){
  const char *const a[]={
   "[" M("iifname","==","br-subscriber") "," CT("in","\"invalid\"") "," DROP "]",
   "[" M("iifname","==","br-subscriber") "," CT("in","{\"set\":[\"invalid\"]}") "," DROP "]",
   "[" M("iifname","==","br-subscriber") "," CT("in","[\"invalid\"]") "," DROP "]",
   "[" M("iifname","==","br-subscriber") "," CT("==","{\"set\":[\"invalid\"]}") "," DROP "]",
   "[" M("iifname","==","br-subscriber") "," CT("==","[\"invalid\"]") "," DROP "]"};
  const char *const b[]={
   "[" M("oifname","==","br-subscriber") "," CT("in","\"invalid\"") "," DROP "]",
   "[" M("oifname","==","br-subscriber") "," CT("in","{\"set\":[\"invalid\"]}") "," DROP "]",
   "[" M("oifname","==","br-subscriber") "," CT("in","[\"invalid\"]") "," DROP "]",
   "[" M("oifname","==","br-subscriber") "," CT("==","{\"set\":[\"invalid\"]}") "," DROP "]",
   "[" M("oifname","==","br-subscriber") "," CT("==","[\"invalid\"]") "," DROP "]"};
  const char *const *v=i?b:a;
  for(unsigned k=0;k<5;k++)if(same_expr(o,v[k]))return 1;
 }
 if(i==3){
  /* nft versions may print a bitmask state match as == or in, and
   * an anonymous set as a set object or array. Require the exact
   * two state names and the rest of the rule without normalization. */
  const char *const alt_w[]={
   "[" M("iifname","==","wan") "," M("oifname","==","br-subscriber") "," CT("==","{\"set\":[\"established\",\"related\"]}") "," JUMP("download") "]",
   "[" M("iifname","==","wan") "," M("oifname","==","br-subscriber") "," CT("in","[\"established\",\"related\"]") "," JUMP("download") "]",
   "[" M("iifname","==","wan") "," M("oifname","==","br-subscriber") "," CT("==","[\"established\",\"related\"]") "," JUMP("download") "]"};
  const char *const alt_p[]={
   "[" M("iifname","==","pppoe-wan") "," M("oifname","==","br-subscriber") "," CT("==","{\"set\":[\"established\",\"related\"]}") "," JUMP("download") "]",
   "[" M("iifname","==","pppoe-wan") "," M("oifname","==","br-subscriber") "," CT("in","[\"established\",\"related\"]") "," JUMP("download") "]",
   "[" M("iifname","==","pppoe-wan") "," M("oifname","==","br-subscriber") "," CT("==","[\"established\",\"related\"]") "," JUMP("download") "]"};
  const char *const *alt=!strcmp(wan,"wan")?alt_w:alt_p;
  for(unsigned k=0;k<3;k++)if(same_expr(o,alt[k]))return 1;
 }
 return same_expr(o,(!strcmp(wan,"pppoe-wan")&&(i==2||i==3))?ppp[i-2]:w[i]);
}
int nf_runtime_guard_policy_parse(const char *text,size_t len,int l2,const char *wan){
 if(!text||!len||len>16384||memchr(text,0,len)||(l2!=0&&l2!=1)||
    !wan||(strcmp(wan,"wan")&&strcmp(wan,"pppoe-wan")))return 0;
 const char *family=l2?"bridge":"inet",*table_name=l2?"nf_l2":"nf_guard";
 size_t lex=0,parsed=0;if(!lexical_keys(text,len,&lex))return 0;
 struct json_tokener *tok=json_tokener_new_ex(16);if(!tok)return 0;
 json_tokener_set_flags(tok,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
 json_object *root=json_tokener_parse_ex(tok,text,(int)len),*rows=NULL;
 unsigned meta=0,table=0,chain=0,rules=0;int ok=0;
 if(!root||json_tokener_get_error(tok)!=json_tokener_success||json_tokener_get_parse_end(tok)!=len||
    !json_object_is_type(root,json_type_object)||json_object_object_length(root)!=1||
    !tree_keys(root,0,&parsed)||parsed!=lex||!json_object_object_get_ex(root,"nftables",&rows)||
    !json_object_is_type(rows,json_type_array))goto done;
 for(size_t i=0;i<json_object_array_length(rows);i++){
  json_object *row=json_object_array_get_idx(rows,i);
  if(!json_object_is_type(row,json_type_object)||json_object_object_length(row)!=1)goto done;
  json_object_object_foreach(row,kind,o){
   if(!json_object_is_type(o,json_type_object))goto done;
   if(!strcmp(kind,"metainfo")){if(i||meta++||!num(o,"json_schema_version",1))goto done;continue;}
   if(!eq(o,"family",family))goto done;
   if(!strcmp(kind,"table")){
    const char *const keys[]={"family","name","handle"};
    if(table++||chain||!eq(o,"name",table_name)||!allowed(o,keys,3))goto done;
    continue;
   }
   if(!eq(o,"table",table_name))goto done;
   if(!strcmp(kind,"chain")){
    const char *const keys[]={"family","table","name","handle","type","hook","prio","policy"};
    if(chain++||!allowed(o,keys,8)||!eq(o,"name","forward")||!eq(o,"type","filter")||
       !eq(o,"hook","forward")||!num(o,"prio",-5)||!eq(o,"policy","accept"))goto done;
   }else if(!strcmp(kind,"rule")){
    const char *const keys[]={"family","table","chain","handle","expr"};
    if(!chain||!eq(o,"chain","forward")||!allowed(o,keys,5))goto done;
    if(l2){
     const char *const expected[]={"[" M("ibrname","==","br-subscriber") "," DROP "]",
                                  "[" M("obrname","==","br-subscriber") "," DROP "]"};
     if(rules>=2||!same_expr(o,expected[rules]))goto done;
    }else if(!runtime_forward_rule(o,rules,wan))goto done;
    rules++;
   }else goto done;
  }
 }
 ok=meta==1&&(!l2||table==1)&&chain==1&&rules==(l2?2u:6u);
 done:if(root)json_object_put(root);json_tokener_free(tok);return ok;
}

/* Successful bounded global "nft -j list flowtables" output. Refuse
 * anything other than a single schema header. This does not prove
 * absence of vendor acceleration outside the nft flowtable subsystem. */
int nf_runtime_no_flowtables_parse(const char *text,size_t len){
 if(!text||!len||len>16384||memchr(text,0,len))return 0;
 size_t lex=0,parsed=0;if(!lexical_keys(text,len,&lex))return 0;
 struct json_tokener *tok=json_tokener_new_ex(16);if(!tok)return 0;
 json_tokener_set_flags(tok,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
 json_object *root=json_tokener_parse_ex(tok,text,(int)len),*rows=NULL,*row=NULL,*meta=NULL;
 int ok=root&&json_tokener_get_error(tok)==json_tokener_success&&json_tokener_get_parse_end(tok)==len&&
  json_object_is_type(root,json_type_object)&&json_object_object_length(root)==1&&
  tree_keys(root,0,&parsed)&&parsed==lex&&json_object_object_get_ex(root,"nftables",&rows)&&
  json_object_is_type(rows,json_type_array)&&json_object_array_length(rows)==1&&
  (row=json_object_array_get_idx(rows,0))&&json_object_is_type(row,json_type_object)&&
  json_object_object_length(row)==1&&json_object_object_get_ex(row,"metainfo",&meta)&&
  json_object_is_type(meta,json_type_object)&&num(meta,"json_schema_version",1);
 if(root)json_object_put(root);
 json_tokener_free(tok);return ok;
}

/* Successful bounded global list tables snapshot. Exactly one expected
 * inet nds_filter, no alternate family of same name. Presence only,
 * not proof of table contents, ownership or continuous integrity. */
int nf_runtime_nds_table_parse(const char *text,size_t len){
 if(!text||!len||len>16384||memchr(text,0,len))return 0;
 size_t lex=0,parsed=0;if(!lexical_keys(text,len,&lex))return 0;
 struct json_tokener *tok=json_tokener_new_ex(16);if(!tok)return 0;
 json_tokener_set_flags(tok,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
 json_object *root=json_tokener_parse_ex(tok,text,(int)len),*rows=NULL;
 unsigned meta=0,nds=0;int ok=0;
 if(!root||json_tokener_get_error(tok)!=json_tokener_success||json_tokener_get_parse_end(tok)!=len||
    !json_object_is_type(root,json_type_object)||json_object_object_length(root)!=1||
    !tree_keys(root,0,&parsed)||parsed!=lex||!json_object_object_get_ex(root,"nftables",&rows)||
    !json_object_is_type(rows,json_type_array))goto done;
 for(size_t i=0;i<json_object_array_length(rows);i++){
  json_object *row=json_object_array_get_idx(rows,i),*o=NULL,*name=NULL,*family=NULL;
  if(!json_object_is_type(row,json_type_object)||json_object_object_length(row)!=1)goto done;
  if(json_object_object_get_ex(row,"metainfo",&o)){
   if(i||meta++||!json_object_is_type(o,json_type_object)||!num(o,"json_schema_version",1))goto done;
   continue;
  }
  if(!json_object_object_get_ex(row,"table",&o)||!json_object_is_type(o,json_type_object)||
     !json_object_object_get_ex(o,"name",&name)||!json_object_is_type(name,json_type_string)||
     !json_object_object_get_ex(o,"family",&family)||!json_object_is_type(family,json_type_string)||
     strlen(json_object_get_string(name))!=(size_t)json_object_get_string_len(name)||
     strlen(json_object_get_string(family))!=(size_t)json_object_get_string_len(family))goto done;
  if(eq(o,"name","nds_filter")&&(!eq(o,"family","inet")||nds++))goto done;
 }
 ok=meta==1&&nds==1;
 done:if(root)json_object_put(root);json_tokener_free(tok);return ok;
}
