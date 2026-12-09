/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "web_service_review.h"
#include "review_json_keys.h"
#include <limits.h>
#include <string.h>
#define ROOT "/usr/share/netflow-candidate/www"
static const char *const admin[]={"/usr/sbin/uhttpd","-f","-h",ROOT "/admin","-s","192.168.1.1:443","-C","/etc/netflow/identity/admin.crt","-K","/etc/netflow/identity/admin.key","-x","/cgi-bin","-S","-D","-n","8","-t","15",NULL};
static const char *const portal[]={"/usr/sbin/uhttpd","-f","-h",ROOT "/portal","-p","10.77.30.1:8080","-x","/cgi-bin","-S","-D","-n","8","-t","15",NULL};
static json_object *get(json_object *o,const char *name,enum json_type type){
 json_object *v=NULL;return json_object_object_get_ex(o,name,&v)&&json_object_is_type(v,type)?v:NULL;
}
static int instance(json_object *o,const char *name,const char *const *argv,pid_t *out){
 json_object *i=get(o,name,json_type_object);
 if(!i)return 0;
 json_object *running=get(i,"running",json_type_boolean),*pid=get(i,"pid",json_type_int),*cmd=get(i,"command",json_type_array);
 if(!running||!json_object_get_boolean(running)||!pid||!cmd)return 0;
 int64_t p=json_object_get_int64(pid);if(p<=1||p>INT_MAX)return 0;
 size_t count=0;while(argv[count])count++;
 if(json_object_array_length(cmd)!=count)return 0;
 for(size_t j=0;j<count;j++){
  json_object *v=json_object_array_get_idx(cmd,j);
  if(!json_object_is_type(v,json_type_string)||(size_t)json_object_get_string_len(v)!=strlen(argv[j])||
     strcmp(json_object_get_string(v),argv[j]))return 0;
 }
 *out=(pid_t)p;return 1;
}
nf_service_inventory_state nf_web_service_parse(const char *data,size_t len,nf_web_pids *out){
 if(!out)return NF_SERVICE_UNKNOWN;
 *out=(nf_web_pids){0};
 if(!data||!len||len>65536||memchr(data,0,len))return NF_SERVICE_UNKNOWN;
 size_t lex=0,parsed=0;if(!lexical_keys(data,len,&lex))return NF_SERVICE_UNKNOWN;
 struct json_tokener *tok=json_tokener_new_ex(16);if(!tok)return NF_SERVICE_UNKNOWN;
 json_tokener_set_flags(tok,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
 json_object *root=json_tokener_parse_ex(tok,data,(int)len),*svc,*instances;
 nf_service_inventory_state state=NF_SERVICE_UNKNOWN;nf_web_pids p={0};
 if(!root||json_tokener_get_error(tok)!=json_tokener_success||json_tokener_get_parse_end(tok)!=len||
    !json_object_is_type(root,json_type_object)||!tree_keys(root,0,&parsed)||parsed!=lex)goto done;
 if(!json_object_object_length(root)){state=NF_SERVICE_UNREGISTERED;goto done;}
 if(json_object_object_length(root)!=1||!(svc=get(root,"netflow-web",json_type_object))||
    !(instances=get(svc,"instances",json_type_object))||json_object_object_length(instances)!=2||
    !instance(instances,"admin",admin,&p.admin)||!instance(instances,"portal",portal,&p.portal)||p.admin==p.portal)goto done;
 *out=p;state=NF_SERVICE_RUNNING;
 done:if(root)json_object_put(root);json_tokener_free(tok);return state;
}
