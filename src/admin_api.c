#define _GNU_SOURCE
/* Host-validated CGI adapter; NOT installed or enabled on OpenWrt. */
#include <sqlite3.h>
#include <json-c/json.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <inttypes.h>
#include "billing.h"
#include "auth.h"
#include "ledger.h"
#include "personal_inventory.h"
#include "accounting_settings.h"
#include "traffic_cache.h"
#include "listener_policy.h"
#include "netconfig.h"
#include <openssl/crypto.h>
#ifdef NF_NATIVE_UCI_LAB
#include <openssl/rand.h>
#include "stage_audit.h"
#include <unistd.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#endif
#ifndef NF_DB_PATH
#define NF_DB_PATH "/etc/netflow/netflow.sqlite"
#endif
#define MAX_BODY 8192
static const char *env(const char *k){const char *v=getenv(k);return v?v:"";}
static int sql(sqlite3 *d,const char *s){return sqlite3_exec(d,s,0,0,0)==SQLITE_OK;}
static int prep(sqlite3 *d,sqlite3_stmt **s,const char *q){sqlite3_finalize(*s);*s=NULL;return sqlite3_prepare_v2(d,q,-1,s,0)==SQLITE_OK;}
static int txt(sqlite3_stmt *s,int i,const char *v){return sqlite3_bind_text(s,i,v,-1,SQLITE_TRANSIENT)==SQLITE_OK;}
static int num(sqlite3_stmt *s,int i,int64_t v){return sqlite3_bind_int64(s,i,v)==SQLITE_OK;}
static int textfield(json_object *o,const char *k,const char **v,size_t min,size_t max){
 json_object *x;if(!json_object_object_get_ex(o,k,&x)||!json_object_is_type(x,json_type_string))return 0;
 *v=json_object_get_string(x);size_t n=(size_t)json_object_get_string_len(x);
 if(n<min||n>max||strlen(*v)!=n)return 0;
 for(size_t i=0;i<n;i++)if((unsigned char)(*v)[i]<32||(unsigned char)(*v)[i]==127)return 0;
 return 1;
}
static int intfield(json_object *o,const char *k,int64_t *v,int64_t lo,int64_t hi){
 json_object *x;if(!json_object_object_get_ex(o,k,&x)||!json_object_is_type(x,json_type_int))return 0;
 *v=json_object_get_int64(x);return *v>=lo&&*v<=hi;
}
static int macnorm(const char *in,char out[18]){
 unsigned first=0;int nonzero=0;if(strlen(in)!=17)return 0;
 for(int i=0;i<17;i++){unsigned char c=in[i];if(i%3==2){if(c!=':')return 0;out[i]=':';continue;}
 if(c>='A'&&c<='F')c=(unsigned char)(c+32);
 if(!((c>='a'&&c<='f')||(c>='0'&&c<='9')))return 0;
 unsigned n=c<='9'?c-'0':c-'a'+10;if(i<2)first=first*16+n;if(n)nonzero=1;out[i]=(char)c;}
 out[17]=0;return nonzero&&!(first&1);
}
static int dateok(const char *s,int anchor){nf_date d={0},x;char b[11];
 return strlen(s)==10&&sscanf(s,"%4d-%2d-%2d",&d.year,&d.month,&d.day)==3&&nf_date_valid(d)&&
 snprintf(b,sizeof b,"%04d-%02d-%02d",d.year,d.month,d.day)==10&&!strcmp(b,s)&&nf_cycle_advance(d,anchor,1,&x);}
static int respond(int status,json_object *o){
 const char *reason=status==200?"OK":status==201?"Created":status==400?"Bad Request":status==401?"Unauthorized":status==403?"Forbidden":status==404?"Not Found":status==405?"Method Not Allowed":status==409?"Conflict":status==413?"Payload Too Large":status==429?"Too Many Requests":"Internal Server Error";
 printf("Status: %d %s\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n",status,reason);
 if(status==401)printf("WWW-Authenticate: Bearer\r\n");
 printf("\r\n%s\n",json_object_to_json_string_ext(o,JSON_C_TO_STRING_PLAIN));json_object_put(o);return 0;
}
static int error(int status,const char *message){json_object *o=json_object_new_object();json_object_object_add(o,"error",json_object_new_string(message));return respond(status,o);}
static int authenticate(sqlite3 *d,sqlite3_stmt **s,char actor[65],int *admin,time_t now){
 const char *h=env("HTTP_AUTHORIZATION");if(strncmp(h,"Bearer ",7)||strlen(h+7)!=64)return 0;
 for(size_t i=7;h[i];i++)if(!((h[i]>='0'&&h[i]<='9')||(h[i]>='a'&&h[i]<='f')))return 0;
 unsigned char digest[32];unsigned int len=0;
 if(!EVP_Digest(h+7,64,digest,&len,EVP_sha256(),NULL)||len!=32)return -1;
 if(!prep(d,s,"SELECT actor,role FROM admin_sessions WHERE digest=?1 AND revoked=0 AND expires_at>?2")||
 sqlite3_bind_blob(*s,1,digest,32,SQLITE_TRANSIENT)!=SQLITE_OK||!num(*s,2,now))return -1;
 int rc=sqlite3_step(*s);if(rc==SQLITE_DONE)return 0;if(rc!=SQLITE_ROW)return -1;
 const unsigned char *a=sqlite3_column_text(*s,0),*r=sqlite3_column_text(*s,1);
 if(!a||!r||sqlite3_column_bytes(*s,0)>64)return -1;
 snprintf(actor,65,"%s",a);*admin=!strcmp((const char*)r,"admin");return 1;
}
static json_object *body(int *status){
 const char *l=env("CONTENT_LENGTH"),*ct=env("CONTENT_TYPE");size_t n=0;
 if(strcmp(ct,"application/json")||!*l){*status=400;return NULL;}
 for(;*l;l++){if(*l<'0'||*l>'9'){*status=400;return NULL;}n=n*10+(size_t)(*l-'0');if(n>MAX_BODY){*status=413;return NULL;}}
 if(!n){*status=400;return NULL;}
 char buf[MAX_BODY+1];if(fread(buf,1,n,stdin)!=n||memchr(buf,0,n)){*status=400;return NULL;}buf[n]=0;
 struct json_tokener *t=json_tokener_new_ex(16);if(!t){*status=500;return NULL;}
 json_tokener_set_flags(t,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
 json_object *o=json_tokener_parse_ex(t,buf,(int)n);int ok=json_tokener_get_error(t)==json_tokener_success&&json_tokener_get_parse_end(t)==n&&o&&json_object_is_type(o,json_type_object);
 json_tokener_free(t);
 /* All request schemas are flat objects. Count member separators outside strings;
    duplicate JSON keys and nested object members cannot silently collapse. */
 if(ok){int quoted=0,escaped=0;size_t members=0;for(size_t i=0;i<n;i++){char c=buf[i];if(quoted){if(escaped)escaped=0;else if(c=='\\')escaped=1;else if(c=='"')quoted=0;}else if(c=='"')quoted=1;else if(c==':')members++;}ok=members==(size_t)json_object_object_length(o);}
 if(!ok){if(o)json_object_put(o);*status=400;return NULL;}return o;
}
/* Bound SQL VM work on unindexed legacy v5 history as well as corrupt
 * or unusually large transaction histories. No partial outcome on interrupt. */
static int audit_budget(void *ctx){
 unsigned *remaining=ctx;
 return --*remaining==0;
}
static int audit(sqlite3 *d,sqlite3_stmt **s,const char *actor,const char *action,const char *subject,time_t now){
 return prep(d,s,"INSERT INTO admin_audit(actor,action,subject,recorded_at) VALUES(?1,?2,?3,?4)")&&txt(*s,1,actor)&&txt(*s,2,action)&&txt(*s,3,subject)&&num(*s,4,now)&&sqlite3_step(*s)==SQLITE_DONE;
}
#define DB(expr) do{if(!(expr))goto done;}while(0)
#define CHECK(expr) do{if(!(expr)){status=400;goto done;}}while(0)
int main(void){
 const char *path=env("PATH_INFO"),*method=env("REQUEST_METHOD");
 if(strcmp(env("HTTPS"),"on"))return error(403,"https_required");
 if(!nf_listener_peer(env("SERVER_ADDR"),env("REMOTE_ADDR"),NF_ADMIN_ADDR))return error(403,"management_listener_required");
 int write=!strcmp(method,"POST");if(!write&&strcmp(method,"GET"))return error(405,"method_not_allowed");
 if(*env("QUERY_STRING"))return error(400,"query_not_supported");
 time_t now=time(NULL);if(now<1577836800)return error(500,"clock_unavailable");
 sqlite3 *d=NULL;sqlite3_stmt *s=NULL;json_object *in=NULL,*out=NULL;int status=500,admin=0,rc,tx=0;char actor[65]={0},subject[32]={0},mac[18],login_token[65]={0};const char *detail=NULL;
 const char *dbpath=NF_DB_PATH;
#ifdef NF_HOST_TEST
 dbpath=env("NF_TEST_DB");
#endif
 if(write){in=body(&status);if(!in)goto done;status=500;}
 DB(sqlite3_open_v2(dbpath,&d,SQLITE_OPEN_READWRITE,NULL)==SQLITE_OK);sqlite3_busy_timeout(d,2000);
 DB(sql(d,"PRAGMA foreign_keys=ON")&&prep(d,&s,"PRAGMA user_version")&&sqlite3_step(s)==SQLITE_ROW&&sqlite3_column_int(s,0)==5);
 sqlite3_finalize(s);s=NULL;
#ifdef NF_NATIVE_UCI_LAB
 if(write&&(!strcmp(path,"/setup/lab-apply")||!strcmp(path,"/setup/lab-confirm")))
  DB(sql(d,"PRAGMA synchronous=FULL"));
#endif
 DB(sql(d,write?"BEGIN IMMEDIATE":"BEGIN"));tx=1;
 /* Input reads and SQLite lock acquisition may cross session expiry. */
 time_t authenticated_at=time(NULL);
 DB(authenticated_at>=now);
 now=authenticated_at;
 if(write&&!strcmp(path,"/login")){
  const char *user,*password;
  CHECK(json_object_object_length(in)==2&&textfield(in,"username",&user,1,64)&&textfield(in,"password",&password,1,128));
  rc=nf_login(d,user,password,now,login_token);status=rc;
  if(rc==200){status=500;DB(audit(d,&s,user,"login",user,now));out=json_object_new_object();json_object_object_add(out,"token",json_object_new_string(login_token));json_object_object_add(out,"expires_in",json_object_new_int(28800));status=200;}
  OPENSSL_cleanse(login_token,sizeof login_token);
  if(rc==401||rc==429){if(!sql(d,"COMMIT"))status=500;else tx=0;}
  goto done;
 }
 rc=authenticate(d,&s,actor,&admin,now);if(rc<=0){status=rc==0?401:500;goto done;}
 if(write&&(!strcmp(path,"/logout")||!strcmp(path,"/logout-all"))){
  CHECK(json_object_object_length(in)==0);DB(nf_logout(d,env("HTTP_AUTHORIZATION")+7,actor,!strcmp(path,"/logout-all"))==200&&audit(d,&s,actor,path,actor,now));out=json_object_new_object();json_object_object_add(out,"ok",json_object_new_boolean(1));status=200;goto done;
 }
 if(write&&!admin){status=403;goto done;}
#ifdef NF_NATIVE_UCI_LAB
 /* Lab-only: compiled only by the isolated Docker test. No production route,
    executable or activation is installed by the candidate package. */
 if(!strcmp(path,"/setup/lab-confirm")||!strcmp(path,"/setup/lab-apply")){
  int apply=!strcmp(path,"/setup/lab-apply");
  if(!write){status=405;goto done;}
  if(!admin||strcmp(env("HTTP_ORIGIN"),"https://" NF_ADMIN_ADDR)||
     access("/etc/netflow/.native-uci-lab",F_OK)){status=403;goto done;}
  const char *id=NULL,*generation=NULL;
  char generated[65];
  if(apply){
   /* No arbitrary UCI input: only the separately staged root-private fixture.
      Generate the transaction ID on the server; never accept a caller ID. */
   CHECK(json_object_object_length(in)==1&&textfield(in,"generation_id",&generation,64,64)&&strspn(generation,"0123456789abcdef")==64);
   unsigned char random[32];
   DB(RAND_bytes(random,sizeof random)==1);
   for(size_t i=0;i<sizeof random;i++)snprintf(generated+i*2,3,"%02x",(unsigned)random[i]);
   OPENSSL_cleanse(random,sizeof random);
   id=generated;
  }else{
   CHECK(json_object_object_length(in)==1&&textfield(in,"transaction_id",&id,64,64)&&strspn(id,"0123456789abcdef")==64);
  }
  unsigned char digest[32];unsigned int digest_len=0;char owner[65];
  DB(EVP_Digest(env("HTTP_AUTHORIZATION")+7,64,digest,&digest_len,EVP_sha256(),NULL)&&digest_len==32);
  for(size_t i=0;i<sizeof digest;i++)snprintf(owner+i*2,3,"%02x",(unsigned)digest[i]);
  OPENSSL_cleanse(digest,sizeof digest);
  /* Commit an immutable intent before external side effects. A crash may
     leave an intent without result, never an unaudited successful attempt.
     Do not persist the bearer or its digest in SQLite audit. */
  DB(audit(d,&s,actor,apply?"setup_apply_intent":"setup_confirm_intent",id,now));
  if(apply){
   char binding[NF_STAGE_AUDIT_SUBJECT];
   DB(nf_stage_audit_subject(binding,id,generation)&&audit(d,&s,actor,"setup_generation_intent",binding,now));
  }
  sqlite3_finalize(s);s=NULL;
  DB(sql(d,"COMMIT"));tx=0;
  pid_t pid=fork();
  DB(pid>=0);
  if(!pid){
   int fd=open("/dev/null",O_WRONLY);
   if(fd<0||dup2(fd,STDOUT_FILENO)<0||dup2(fd,STDERR_FILENO)<0)_exit(127);
   if(fd>STDERR_FILENO)close(fd);
   char *const clean_env[]={"PATH=/usr/sbin:/usr/bin:/sbin:/bin",NULL};
   if(apply)execle("/usr/libexec/netflow-candidate/uci-transaction","uci-transaction","begin-http",id,owner,generation,(char*)NULL,clean_env);
   else execle("/usr/libexec/netflow-candidate/uci-transaction","uci-transaction","confirm-http",id,owner,(char*)NULL,clean_env);
   _exit(127);
  }
  int child;pid_t got;
  do{got=waitpid(pid,&child,0);}while(got<0&&errno==EINTR);
  DB(got==pid);
  int success=WIFEXITED(child)&&WEXITSTATUS(child)==0;
  DB(sql(d,"BEGIN IMMEDIATE"));tx=1;
  DB(audit(d,&s,actor,success?(apply?"setup_apply_accepted":"setup_confirm_accepted"):(apply?"setup_apply_rejected":"setup_confirm_rejected"),id,time(NULL)));
  sqlite3_finalize(s);s=NULL;
  DB(sql(d,"COMMIT"));tx=0;
  if(!success){status=409;goto done;}
  out=json_object_new_object();DB(out);
  if(apply){
   json_object_object_add(out,"transaction_id",json_object_new_string(id));
   json_object_object_add(out,"pending",json_object_new_boolean(1));
  }else json_object_object_add(out,"confirmed",json_object_new_boolean(1));
  status=200;goto done;
 }
#endif
 /* Authenticated, read-only capability contract. Never invoke a privileged
  * diagnostic from CGI or claim observations from a package capability. */
 if(!strcmp(path,"/setup/capabilities")){
  if(write){status=405;goto done;}
  if(!admin){status=403;goto done;}
  out=json_object_new_object();DB(out);
  json_object_object_add(out,"validation_available",json_object_new_boolean(1));
  json_object_object_add(out,"activation_available",json_object_new_boolean(0));
  json_object_object_add(out,"rollback_scope",json_object_new_string("firewall_only"));
  json_object_object_add(out,"native_qualification",json_object_new_string("pending"));
  status=200;goto done;
 }
 /* Read back the durable terminal decision only; never infer pending or
    successful activation from a request intent/HTTP result. A new valid
    admin session for the initiating actor may read history, not confirm. */
 if(!strncmp(path,"/setup/transactions/",20)){
  if(write){status=405;goto done;}
  if(!admin){status=403;goto done;}
  const char *id=path+20;
  CHECK(strlen(id)==64&&strspn(id,"0123456789abcdef")==64);
  unsigned budget=1000;
  sqlite3_progress_handler(d,1000,audit_budget,&budget);
  int lookup_ok=prep(d,&s,"SELECT "
   "count(CASE WHEN action='setup_apply_intent' THEN 1 END),"
   "count(CASE WHEN action='setup_apply_intent' AND actor=?2 THEN 1 END),"
   "count(CASE WHEN action='setup_tx_confirmed' THEN 1 END),"
   "count(CASE WHEN action='setup_tx_rolledback' THEN 1 END),"
   "count(CASE WHEN action IN ('setup_tx_confirmed','setup_tx_rolledback') AND actor=?2 THEN 1 END) "
   "FROM admin_audit WHERE subject=?1 AND action IN ('setup_apply_intent','setup_tx_confirmed','setup_tx_rolledback')")&&txt(s,1,id)&&txt(s,2,actor)&&sqlite3_step(s)==SQLITE_ROW;
  sqlite3_progress_handler(d,0,NULL,NULL);
  DB(lookup_ok);
  int64_t intents=sqlite3_column_int64(s,0),owned=sqlite3_column_int64(s,1);
  int64_t confirmed=sqlite3_column_int64(s,2),rolledback=sqlite3_column_int64(s,3),terminal_owned=sqlite3_column_int64(s,4);
  if(!owned){status=404;goto done;}
  /* Contradictory/duplicate or misattributed audit is not a valid decision. */
  DB(intents==1&&owned==1&&confirmed<=1&&rolledback<=1&&confirmed+rolledback<=1&&terminal_owned==confirmed+rolledback);
  out=json_object_new_object();DB(out);
  json_object_object_add(out,"transaction_id",json_object_new_string(id));
  json_object_object_add(out,"outcome",json_object_new_string(confirmed?"confirmed":rolledback?"rolled_back":"unresolved"));
  status=200;goto done;
 }
 /* Offline wizard: validate the existing native UCI planner in memory only.
    No UCI invocation, file, service, secret echo, or activation is permitted. */
 if(!strcmp(path,"/setup/validate")){
  if(!write){status=405;goto done;}
  if(!admin||strcmp(env("HTTP_ORIGIN"),"https://" NF_ADMIN_ADDR)){status=403;goto done;}
  nf_config cfg={0};const char *uplink=NULL;int64_t guest,radio,ch24,ch5;
  CHECK(json_object_object_length(in)==14&&textfield(in,"uplink",&uplink,4,5)&&
   textfield(in,"personal_ssid",&cfg.personal_ssid,1,32)&&textfield(in,"personal_key",&cfg.personal_key,12,63)&&
   textfield(in,"portal_ssid",&cfg.portal_ssid,1,32)&&textfield(in,"guest_ssid",&cfg.guest_ssid,0,32)&&
   textfield(in,"guest_key",&cfg.guest_key,0,63)&&textfield(in,"isp_user",&cfg.isp_user,0,128)&&
   textfield(in,"isp_password",&cfg.isp_password,0,128)&&textfield(in,"wisp_ssid",&cfg.wisp_ssid,0,32)&&
   textfield(in,"wisp_key",&cfg.wisp_key,0,63)&&intfield(in,"guest",&guest,0,1)&&
   intfield(in,"wisp_radio",&radio,0,1)&&intfield(in,"channel24",&ch24,0,11)&&intfield(in,"channel5",&ch5,0,161));
  CHECK(!strcmp(uplink,"dhcp")||!strcmp(uplink,"pppoe")||!strcmp(uplink,"wisp"));
  cfg.uplink=!strcmp(uplink,"dhcp")?NF_WIRED_DHCP:!strcmp(uplink,"pppoe")?NF_WIRED_PPPOE:NF_WISP_DHCP;
  cfg.guest=(int)guest;cfg.wisp_radio=(int)radio;cfg.channel24=(int)ch24;cfg.channel5=(int)ch5;
  /* Do not accept unrelated retained passwords when a form section is disabled. */
  CHECK((cfg.guest||(!*cfg.guest_ssid&&!*cfg.guest_key))&&
   (cfg.uplink==NF_WIRED_PPPOE||(!*cfg.isp_user&&!*cfg.isp_password))&&
   (cfg.uplink==NF_WISP_DHCP||(!*cfg.wisp_ssid&&!*cfg.wisp_key)));
  char *plan=NULL;size_t length=0;FILE *mem=open_memstream(&plan,&length);
  DB(mem);
  int valid=nf_config_render(mem,&cfg);
  if(fclose(mem))valid=0;
  if(plan){OPENSSL_cleanse(plan,length);free(plan);}
  CHECK(valid&&length>0&&length<=16384);
  out=json_object_new_object();DB(out);
  json_object_object_add(out,"validated",json_object_new_boolean(1));
  json_object_object_add(out,"applied",json_object_new_boolean(0));
  json_object_object_add(out,"saved",json_object_new_boolean(0));
  status=200;goto done;
 }
 /* Public generic notice only; no customer-specific values, URLs or HTML rendering. */
 if(!strcmp(path,"/settings/portal")){
  if(!admin){status=403;goto done;}
  if(write){
   if(strcmp(env("HTTP_ORIGIN"),"https://" NF_ADMIN_ADDR)){status=403;goto done;}
   const char *title,*message;
   CHECK(json_object_object_length(in)==2&&textfield(in,"grace_title",&title,0,240)&&textfield(in,"grace_message",&message,0,1200)&&
    ((!*title&&!*message)|| (strspn(title," ")<strlen(title)&&strspn(message," ")<strlen(message))));
   DB(prep(d,&s,"UPDATE portal_settings SET grace_title=?1,grace_message=?2 WHERE singleton=1")&&txt(s,1,title)&&txt(s,2,message)&&sqlite3_step(s)==SQLITE_DONE&&sqlite3_changes(d)==1);
   DB(audit(d,&s,actor,path,"portal_settings",now));
  }
  DB(prep(d,&s,"SELECT grace_title,grace_message FROM portal_settings WHERE singleton=1")&&sqlite3_step(s)==SQLITE_ROW);
  out=json_object_new_object();DB(out);
  for(int i=0;i<2;i++){const unsigned char *v=sqlite3_column_text(s,i);DB(v);json_object_object_add(out,sqlite3_column_name(s,i),json_object_new_string((const char*)v));}
  status=200;goto done;
 }
 /* Independent business settings transaction; does not change existing customer fees. */
 if(!strcmp(path,"/settings/business")){
  if(!admin){status=403;goto done;}
  if(write){
   if(strcmp(env("HTTP_ORIGIN"),"https://" NF_ADMIN_ADDR)){status=403;goto done;}
   const char *brand,*accent,*number;int64_t fee;
   CHECK(json_object_object_length(in)==4&&textfield(in,"brand_name",&brand,1,80)&&strspn(brand," ")!=strlen(brand)&&
    textfield(in,"accent",&accent,7,7)&&accent[0]=='#'&&strspn(accent+1,"0123456789abcdef")==6&&
    textfield(in,"bkash_number",&number,0,11)&&(!*number||(strlen(number)==11&&!strncmp(number,"01",2)&&strspn(number,"0123456789")==11))&&
    intfield(in,"default_fee_minor",&fee,0,1000000000000LL));
   DB(prep(d,&s,"UPDATE business_settings SET brand_name=?1,accent=?2,bkash_number=?3,default_fee_minor=?4 WHERE singleton=1")&&
    txt(s,1,brand)&&txt(s,2,accent)&&txt(s,3,number)&&num(s,4,fee)&&sqlite3_step(s)==SQLITE_DONE&&sqlite3_changes(d)==1);
   DB(audit(d,&s,actor,path,"business_settings",now));
  }
  DB(prep(d,&s,"SELECT brand_name,accent,bkash_number,default_fee_minor FROM business_settings WHERE singleton=1")&&sqlite3_step(s)==SQLITE_ROW);
  out=json_object_new_object();DB(out);
  for(int i=0;i<3;i++){const unsigned char *v=sqlite3_column_text(s,i);DB(v);json_object_object_add(out,sqlite3_column_name(s,i),json_object_new_string((const char*)v));}
  json_object_object_add(out,"default_fee_minor",json_object_new_int64(sqlite3_column_int64(s,3)));
  status=200;goto done;
 }
 if(!strcmp(path,"/devices/personal")){
  if(write){status=405;goto done;}
  if(!admin){status=403;goto done;}
  /* Release the read transaction before the bounded kernel observation.
     Reauthenticate after it before returning private inventory. */
  sqlite3_finalize(s);s=NULL;DB(sql(d,"COMMIT"));tx=0;
  nf_personal_device rows[NF_PERSONAL_MAX];size_t count=0;
  int available=nf_personal_inventory(rows,NF_PERSONAL_MAX,&count);
  time_t finished=time(NULL);DB(finished>=now);
  DB(sql(d,"BEGIN"));tx=1;
  rc=authenticate(d,&s,actor,&admin,finished);
  if(rc<=0){status=rc==0?401:500;goto done;}if(!admin){status=403;goto done;}
  out=json_object_new_object();DB(out);
  json_object *items=json_object_new_array();DB(items);
  json_object_object_add(out,"items",items);
  json_object_object_add(out,"state",json_object_new_string(available?"observed":"unavailable"));
  if(available){
   DB(count<=NF_PERSONAL_MAX);
   for(size_t i=0;i<count;i++){
    json_object *row=json_object_new_object();DB(row);
    json_object_array_add(items,row);
    json_object_object_add(row,"ip",json_object_new_string(rows[i].ip));
    json_object_object_add(row,"mac",json_object_new_string(rows[i].mac));
    json_object_object_add(row,"connection_type",json_object_new_string("unknown"));
    json_object_object_add(row,"router",json_object_new_string("unknown"));
   }
   json_object_object_add(out,"observed_at",json_object_new_int64(finished));
  }
  status=200;goto done;
 }
 if(!write&&!strcmp(path,"/traffic/snapshot")){
  nf_accounting_settings cadence;DB(nf_accounting_read(d,&cadence));
  const char *cache_path=NF_CACHE_DIR;
#ifdef NF_HOST_TEST
  cache_path=env("NF_TEST_CACHE");
#endif
  nf_traffic_cache v;int64_t ms=nf_cache_clock();int valid=nf_cache_read(cache_path,&v)&&ms>=v.mono_ms;
  int fresh=valid&&ms-v.mono_ms<=(int64_t)(2*cadence.collection+5)*1000;
  out=json_object_new_object();DB(out);
  json_object_object_add(out,"state",json_object_new_string(!valid?"unavailable":fresh?"fresh":"stale"));
  json_object_object_add(out,"collection_seconds",json_object_new_int(cadence.collection));
  if(valid){char up[32],down[32];snprintf(up,sizeof up,"%"PRId64,v.up);snprintf(down,sizeof down,"%"PRId64,v.down);
   json_object_object_add(out,"sampled_at",json_object_new_int64(v.sampled_at));
   json_object_object_add(out,"age_seconds",json_object_new_int64((ms-v.mono_ms)/1000));
   json_object_object_add(out,"customer_count",json_object_new_int64(v.count));
   json_object_object_add(out,"generation",json_object_new_int64(v.generation));
   json_object_object_add(out,"generation_up_bytes",json_object_new_string(up));
   json_object_object_add(out,"generation_down_bytes",json_object_new_string(down));
  }
  status=200;goto done;
 }
 if(!strcmp(path,"/settings/accounting")){
  nf_accounting_settings v;DB(nf_accounting_read(d,&v));
  if(write){int64_t c,k;CHECK(json_object_object_length(in)==2&&intfield(in,"collection_seconds",&c,5,60)&&intfield(in,"checkpoint_seconds",&k,30,300)&&nf_accounting_valid(c,k));
   if(c!=v.collection||k!=v.checkpoint){DB(prep(d,&s,"UPDATE accounting_settings SET collection_seconds=?1,checkpoint_seconds=?2 WHERE singleton=1")&&num(s,1,c)&&num(s,2,k)&&sqlite3_step(s)==SQLITE_DONE&&sqlite3_changes(d)==1);
    snprintf(subject,sizeof subject,"%d/%d->%d/%d",v.collection,v.checkpoint,(int)c,(int)k);DB(audit(d,&s,actor,path,subject,now));}
   v=(nf_accounting_settings){(int)c,(int)k};
  }
  out=json_object_new_object();json_object_object_add(out,"collection_seconds",json_object_new_int(v.collection));json_object_object_add(out,"checkpoint_seconds",json_object_new_int(v.checkpoint));json_object_object_add(out,"nominal_unsaved_seconds",json_object_new_int(v.checkpoint+v.collection+5));json_object_object_add(out,"can_write",json_object_new_boolean(admin));status=200;goto done;
 }
 /* Admin-only preview; never reachable through subscriber CGI. */
 if(!strncmp(path,"/billing/grace/",15)){
  if(write){status=405;goto done;}
  if(!admin){status=403;goto done;}
  int64_t cid=0;const char *p=path+15;
  CHECK(*p>='1'&&*p<='9');
  for(;*p;p++){CHECK(*p>='0'&&*p<='9'&&cid<=(INT64_MAX-(*p-'0'))/10);cid=cid*10+(*p-'0');}
  time_t local=now+21600;struct tm *day=gmtime(&local);DB(day);
  nf_date today={day->tm_year+1900,day->tm_mon+1,day->tm_mday};nf_grace_quote q;
  rc=nf_ledger_grace_quote(d,cid,today,&q);
  if(rc!=NF_LEDGER_OK){status=rc==NF_LEDGER_DB_ERROR?500:409;goto done;}
  out=json_object_new_object();DB(out);
  char cutoff[11],cycle[11],renewed[11];
  DB(snprintf(cutoff,sizeof cutoff,"%04d-%02d-%02d",q.grace_until.year,q.grace_until.month,q.grace_until.day)==10);
  DB(snprintf(cycle,sizeof cycle,"%04d-%02d-%02d",q.cycle_end.year,q.cycle_end.month,q.cycle_end.day)==10);
  DB(snprintf(renewed,sizeof renewed,"%04d-%02d-%02d",q.renewed_end.year,q.renewed_end.month,q.renewed_end.day)==10);
  json_object_object_add(out,"customer_id",json_object_new_int64(cid));
  json_object_object_add(out,"monthly_minor",json_object_new_int64(q.monthly_minor));
  json_object_object_add(out,"posted_balance_minor",json_object_new_int64(q.posted_balance_minor));
  json_object_object_add(out,"deferred_minor",json_object_new_int64(q.deferred_minor));
  json_object_object_add(out,"payable_minor",json_object_new_int64(q.payable_minor));
  json_object_object_add(out,"unpaid_deferred_periods",json_object_new_int(q.unpaid_deferred_periods));
  json_object_object_add(out,"cycle_end",json_object_new_string(cycle));
  json_object_object_add(out,"grace_until",json_object_new_string(cutoff));
  json_object_object_add(out,"renewed_end",json_object_new_string(renewed));
  status=200;goto done;
 }
 /* Explicit deferred billing; management admin only. GET reads a single
    customer snapshot, POST uses the existing writer transaction and audit. */
 if(!strncmp(path,"/billing/deferred/",18)||!strcmp(path,"/billing/defer")){
  int defer=!strcmp(path,"/billing/defer");
  if(write!=defer){status=405;goto done;}
  if(!admin||(write&&strcmp(env("HTTP_ORIGIN"),"https://" NF_ADMIN_ADDR))){status=403;goto done;}
  int64_t cid=0;const char *key=NULL,*expected=NULL;nf_date cycle={0};char canonical[11];
  if(defer){
   CHECK(json_object_object_length(in)==3&&intfield(in,"customer_id",&cid,1,INT64_MAX)&&
    textfield(in,"expected_cycle_end",&expected,10,10)&&textfield(in,"key",&key,1,64));
   CHECK(sscanf(expected,"%4d-%2d-%2d",&cycle.year,&cycle.month,&cycle.day)==3&&nf_date_valid(cycle)&&
    snprintf(canonical,sizeof canonical,"%04d-%02d-%02d",cycle.year,cycle.month,cycle.day)==10&&!strcmp(expected,canonical));
  }else{
   const char *p=path+18;
   CHECK(*p>='1'&&*p<='9');
   for(;*p;p++){CHECK(*p>='0'&&*p<='9'&&cid<=(INT64_MAX-(*p-'0'))/10);cid=cid*10+(*p-'0');}
  }
  DB(prep(d,&s,"SELECT kind,cycle_end,blocked,archived,fee_minor FROM customers WHERE id=?1")&&num(s,1,cid));
  rc=sqlite3_step(s);if(rc==SQLITE_DONE){status=404;goto done;}DB(rc==SQLITE_ROW);
  const char *kind=(const char*)sqlite3_column_text(s,0),*end=(const char*)sqlite3_column_text(s,1);
  if(!kind||strcmp(kind,"monthly")||!end){status=409;goto done;}
  DB(strlen(end)==10);memcpy(canonical,end,11);
  int blocked=sqlite3_column_int(s,2),archived=sqlite3_column_int(s,3);
  int64_t fee=sqlite3_column_int64(s,4);
  sqlite3_finalize(s);s=NULL;
  nf_deferred_summary v;
  DB(nf_ledger_deferred_summary(d,cid,&v)==NF_LEDGER_OK);
  if(defer){
   if(blocked||archived||!fee){status=409;goto done;}
   time_t local=now+21600;struct tm *day=gmtime(&local);DB(day);
   nf_date today={day->tm_year+1900,day->tm_mon+1,day->tm_mday};nf_ledger_result result;
   rc=nf_ledger_defer(d,cid,cycle,today,now,key,&result);
   if(rc!=NF_LEDGER_OK){status=rc==NF_LEDGER_INVALID?400:rc==NF_LEDGER_DB_ERROR?500:409;
    if(rc==NF_LEDGER_POLICY_REQUIRED)detail="overdue_policy_required";
    goto done;}
   if(!result.replayed){snprintf(subject,sizeof subject,"%"PRId64,result.id);DB(audit(d,&s,actor,path,subject,now));}
   /* Return a fresh snapshot below, never historical replay as current access. */
   DB(nf_ledger_deferred_summary(d,cid,&v)==NF_LEDGER_OK);
   DB(prep(d,&s,"SELECT cycle_end FROM customers WHERE id=?1")&&num(s,1,cid)&&sqlite3_step(s)==SQLITE_ROW);
   const char *actual=(const char*)sqlite3_column_text(s,0);DB(actual&&strlen(actual)==10);memcpy(canonical,actual,11);
   out=json_object_new_object();DB(out);
   json_object_object_add(out,"replayed",json_object_new_boolean(result.replayed));
  }else{out=json_object_new_object();DB(out);}
  json_object_object_add(out,"customer_id",json_object_new_int64(cid));
  json_object_object_add(out,"cycle_end",json_object_new_string(canonical));
  json_object_object_add(out,"balance_minor",json_object_new_int64(v.balance_minor));
  json_object_object_add(out,"unpaid_minor",json_object_new_int64(v.unpaid_minor));
  json_object_object_add(out,"unpaid_periods",json_object_new_int(v.unpaid_periods));
  json_object_object_add(out,"partial_periods",json_object_new_int(v.partial_periods));
  json_object_object_add(out,"blocked",json_object_new_boolean(blocked));
  json_object_object_add(out,"archived",json_object_new_boolean(archived));
  json_object_object_add(out,"fee_minor",json_object_new_int64(fee));
  status=200;goto done;
 }
 if(!write&&(!strcmp(path,"/customers")||!strcmp(path,"/devices"))){
  const char *q=!strcmp(path,"/customers")?"SELECT id,name,kind,fee_minor,anchor_day,cycle_end,extra_days,blocked,down_kbps,up_kbps,contact,archived FROM customers ORDER BY id LIMIT 101":"SELECT mac,customer_id,state FROM devices ORDER BY mac LIMIT 101";
  DB(prep(d,&s,q));out=json_object_new_object();json_object *rows=json_object_new_array();json_object_object_add(out,"items",rows);int n=0;
  while((rc=sqlite3_step(s))==SQLITE_ROW&&n<100){json_object *row=json_object_new_object();for(int i=0;i<sqlite3_column_count(s);i++){int type=sqlite3_column_type(s,i);json_object *v=type==SQLITE_INTEGER?json_object_new_int64(sqlite3_column_int64(s,i)):type==SQLITE_NULL?NULL:json_object_new_string((const char*)sqlite3_column_text(s,i));json_object_object_add(row,sqlite3_column_name(s,i),v);}json_object_array_add(rows,row);n++;}
  DB(rc==SQLITE_DONE||rc==SQLITE_ROW);json_object_object_add(out,"truncated",json_object_new_boolean(rc==SQLITE_ROW));status=200;goto done;
 }
 if(!write){status=404;goto done;}
 int64_t id=0,down=0,up=0,fee=0,anchor=0,blocked=0;const char *name=NULL,*contact=NULL,*kind=NULL,*end=NULL,*m=NULL;
 if(!strcmp(path,"/customers")||!strcmp(path,"/requests/approve")){
  int request=!strcmp(path,"/requests/approve");
  CHECK(json_object_object_length(in)==(request?9:8)&&textfield(in,"name",&name,1,100)&&strspn(name," ")!=strlen(name)&&textfield(in,"contact",&contact,0,64)&&textfield(in,"kind",&kind,4,7)&&intfield(in,"fee_minor",&fee,0,1000000000000LL)&&intfield(in,"anchor_day",&anchor,0,31)&&textfield(in,"cycle_end",&end,0,10)&&intfield(in,"down_kbps",&down,0,10000000)&&intfield(in,"up_kbps",&up,0,10000000));
  CHECK((!strcmp(kind,"free")&&!fee&&!anchor&&!*end)||(!strcmp(kind,"monthly")&&anchor>0&&dateok(end,(int)anchor)));
  DB(prep(d,&s,"INSERT INTO customers(name,contact,kind,fee_minor,anchor_day,cycle_end,down_kbps,up_kbps) VALUES(?1,?2,?3,?4,NULLIF(?5,0),NULLIF(?6,''),?7,?8)")&&txt(s,1,name)&&txt(s,2,contact)&&txt(s,3,kind)&&num(s,4,fee)&&num(s,5,anchor)&&txt(s,6,end)&&num(s,7,down)&&num(s,8,up)&&sqlite3_step(s)==SQLITE_DONE);id=sqlite3_last_insert_rowid(d);status=201;
  if(request){status=500;CHECK(textfield(in,"mac",&m,17,17)&&macnorm(m,mac));DB(prep(d,&s,"UPDATE devices SET customer_id=?2,state='approved' WHERE mac=?1 AND state='pending' AND customer_id IS NULL")&&txt(s,1,mac)&&num(s,2,id)&&sqlite3_step(s)==SQLITE_DONE);status=sqlite3_changes(d)==1?201:409;}
 }else if(!strcmp(path,"/payments/apply")){
  nf_ledger_request r={0};nf_ledger_result result;int64_t months,policy;const char *key,*paymethod,*ref;
  CHECK(json_object_object_length(in)==8&&intfield(in,"customer_id",&r.customer_id,1,INT64_MAX)&&intfield(in,"amount_minor",&r.amount_minor,0,1000000000000LL)&&intfield(in,"months",&months,0,120)&&intfield(in,"undo_id",&r.undo_id,0,INT64_MAX)&&intfield(in,"policy",&policy,0,2)&&textfield(in,"key",&key,1,64)&&textfield(in,"method",&paymethod,0,5)&&textfield(in,"reference",&ref,0,64));
  r.months=(int)months;r.policy=(nf_overdue)policy;r.key=key;r.method=paymethod;r.reference=ref;r.recorded_at=now;
  /* Dhaka civil date, fixed UTC+6 pending configurable timezone. */
  time_t local=now+21600;struct tm *day=gmtime(&local);DB(day);r.today=(nf_date){day->tm_year+1900,day->tm_mon+1,day->tm_mday};
  DB(prep(d,&s,"SELECT archived,blocked FROM customers WHERE id=?1")&&num(s,1,r.customer_id));rc=sqlite3_step(s);if(rc==SQLITE_DONE){status=404;goto done;}DB(rc==SQLITE_ROW);if(sqlite3_column_int(s,0)||(months&&sqlite3_column_int(s,1))){status=409;goto done;}sqlite3_finalize(s);s=NULL;
  rc=nf_ledger_apply(d,&r,&result);if(rc!=NF_LEDGER_OK){status=rc==NF_LEDGER_INVALID?400:rc==NF_LEDGER_DB_ERROR?500:409;if(rc==NF_LEDGER_POLICY_REQUIRED)detail="overdue_policy_required";goto done;}
  if(!result.replayed){snprintf(subject,sizeof subject,"%"PRId64,result.id);DB(audit(d,&s,actor,path,subject,now));}
  char date[11];DB(snprintf(date,sizeof date,"%04d-%02d-%02d",result.end.year,result.end.month,result.end.day)==10);
  out=json_object_new_object();json_object_object_add(out,"id",json_object_new_int64(result.id));json_object_object_add(out,"balance_minor",json_object_new_int64(result.balance_minor));json_object_object_add(out,"cycle_end",json_object_new_string(date));json_object_object_add(out,"replayed",json_object_new_boolean(result.replayed));status=200;goto done;
 }else if(!strcmp(path,"/customers/update")){
  CHECK(json_object_object_length(in)==7&&intfield(in,"id",&id,1,INT64_MAX)&&textfield(in,"name",&name,1,100)&&strspn(name," ")!=strlen(name)&&textfield(in,"contact",&contact,0,64)&&intfield(in,"down_kbps",&down,0,10000000)&&intfield(in,"up_kbps",&up,0,10000000)&&intfield(in,"blocked",&blocked,0,1)&&intfield(in,"fee_minor",&fee,0,1000000000000LL));
  DB(prep(d,&s,"UPDATE customers SET name=?2,contact=?3,down_kbps=?4,up_kbps=?5,blocked=?6,fee_minor=?7 WHERE id=?1 AND archived=0 AND (kind='monthly' OR ?7=0)")&&num(s,1,id)&&txt(s,2,name)&&txt(s,3,contact)&&num(s,4,down)&&num(s,5,up)&&num(s,6,blocked)&&num(s,7,fee)&&sqlite3_step(s)==SQLITE_DONE);status=sqlite3_changes(d)==1?200:409;
 }else if(!strcmp(path,"/customers/archive")){
  CHECK(json_object_object_length(in)==1&&intfield(in,"id",&id,1,INT64_MAX));
  DB(prep(d,&s,"UPDATE customers SET archived=1,blocked=1 WHERE id=?1 AND archived=0")&&num(s,1,id)&&sqlite3_step(s)==SQLITE_DONE);status=sqlite3_changes(d)==1?200:409;
 }else if(!strcmp(path,"/devices/approve")){
  CHECK(json_object_object_length(in)==2&&intfield(in,"customer_id",&id,1,INT64_MAX)&&textfield(in,"mac",&m,17,17)&&macnorm(m,mac));
  DB(prep(d,&s,"INSERT INTO devices(mac,customer_id,state) SELECT ?1,id,'approved' FROM customers WHERE id=?2 AND archived=0 AND blocked=0 ON CONFLICT(mac) DO UPDATE SET customer_id=excluded.customer_id,state='approved' WHERE devices.state='pending' AND (devices.customer_id IS NULL OR devices.customer_id=excluded.customer_id)")&&txt(s,1,mac)&&num(s,2,id)&&sqlite3_step(s)==SQLITE_DONE);status=sqlite3_changes(d)==1?200:409;
 }else if(!strcmp(path,"/devices/block")){
  CHECK(json_object_object_length(in)==1&&textfield(in,"mac",&m,17,17)&&macnorm(m,mac));
  DB(prep(d,&s,"UPDATE devices SET state='blocked' WHERE mac=?1 AND state!='blocked'")&&txt(s,1,mac)&&sqlite3_step(s)==SQLITE_DONE);status=sqlite3_changes(d)==1?200:409;
 }else{status=404;goto done;}
 if(status==200||status==201){int success=status;status=500;
  if(m)snprintf(subject,sizeof subject,"%s",mac);else snprintf(subject,sizeof subject,"%"PRId64,id);
  DB(audit(d,&s,actor,path,subject,now));out=json_object_new_object();json_object_object_add(out,"ok",json_object_new_boolean(1));if(id)json_object_object_add(out,"id",json_object_new_int64(id));if(m)json_object_object_add(out,"mac",json_object_new_string(mac));status=success;
 }
 done:OPENSSL_cleanse(login_token,sizeof login_token);sqlite3_finalize(s);if(tx){if(status==200||status==201){if(!sql(d,"COMMIT")){sql(d,"ROLLBACK");status=500;}}else sql(d,"ROLLBACK");}if(d)sqlite3_close(d);if(in)json_object_put(in);
 if((status==200||status==201)&&out)return respond(status,out);
 if(out)json_object_put(out);
 return error(status,detail?detail:status==400?"invalid_request":status==401?"unauthorized":status==403?"forbidden":status==404?"not_found":status==409?"conflict":status==413?"body_too_large":status==429?"rate_limited":"internal_error");
}
