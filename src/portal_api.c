/* Separate subscriber CGI; must be mounted only on the subscriber listener.
   This endpoint never accepts MAC, customer data, or forwarded identity. */
#include "network.h"
#include "listener_policy.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifndef NF_DB_PATH
#define NF_DB_PATH "/etc/netflow/netflow.sqlite"
#endif
static const char *env(const char *k){const char *v=getenv(k);return v?v:"";}
static int reply(int code,const char *reason,const char *state){
 printf("Status: %d %s\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n{\"state\":\"%s\"}\n",code,reason,state);return 0;
}
/* Read global public copy only. Legacy/malformed settings fall back to built-in text.
   Escape every JSON delimiter; no raw HTML, no caller-selected account. */
static int notice_field(sqlite3_stmt *s,int i,char *out,size_t cap){
 if(sqlite3_column_type(s,i)!=SQLITE_TEXT)return 0;
 const unsigned char *v=sqlite3_column_text(s,i);int n=sqlite3_column_bytes(s,i);
 if(!v||n<=0||(size_t)n>=cap||memchr(v,0,(size_t)n))return 0;
 for(int j=0;j<n;j++)if(v[j]<32||v[j]==127)return 0;
 memcpy(out,v,(size_t)n);out[n]=0;return 1;
}
static int notice_read(sqlite3 *db,char title[241],char message[1201]){
 sqlite3_stmt *s=NULL;
 int ok=sqlite3_prepare_v2(db,"SELECT grace_title,grace_message FROM portal_settings WHERE singleton=1",-1,&s,NULL)==SQLITE_OK&&sqlite3_step(s)==SQLITE_ROW&&notice_field(s,0,title,241)&&notice_field(s,1,message,1201);
 sqlite3_finalize(s);return ok;
}
static void json_text(const char *s){
 putchar('"');for(;*s;s++){if(*s=='"'||*s=='\\')putchar('\\');putchar((unsigned char)*s);}putchar('"');
}
int main(void){
 if(!nf_listener_peer(env("SERVER_ADDR"),env("REMOTE_ADDR"),NF_PORTAL_ADDR))return reply(403,"Forbidden","invalid");
 const char *method=env("REQUEST_METHOD"),*path=env("PATH_INFO");int request=!strcmp(method,"POST")&&!strcmp(path,"/request");
 if(!request&&(strcmp(method,"GET")||strcmp(path,"/status")))return reply(404,"Not Found","unavailable");
 if(*env("QUERY_STRING")||(*env("CONTENT_LENGTH")&&strcmp(env("CONTENT_LENGTH"),"0"))||*env("HTTP_TRANSFER_ENCODING"))return reply(400,"Bad Request","invalid");
 /* Stock uhttpd forwards Origin and Content-Type but not arbitrary X headers.
    Exact browser origin plus non-simple media type; no CORS or ambient cookies. */
 if(request&&(strcmp(env("HTTP_ORIGIN"),"http://" NF_PORTAL_ADDR ":8080")||
              strcmp(env("CONTENT_TYPE"),"application/json")))return reply(403,"Forbidden","invalid");
 const char *dbpath=NF_DB_PATH;
#ifdef NF_HOST_TEST
 dbpath=env("NF_TEST_DB");
#endif
 sqlite3 *db=NULL;int rc=sqlite3_open_v2(dbpath,&db,request?SQLITE_OPEN_READWRITE:SQLITE_OPEN_READONLY,NULL);
 if(rc!=SQLITE_OK){if(db)sqlite3_close(db);return reply(503,"Service Unavailable","unavailable");}
 sqlite3_busy_timeout(db,1000);
 nf_date grace={0};char mac[18]={0};nf_net_state state=nf_portal_observed(db,nf_kernel_resolve,NULL,env("REMOTE_ADDR"),request,(int64_t)time(NULL),&grace,mac);
 if(state==NF_NET_ACTIVE&&nf_date_valid(grace)){
  char title[241],message[1201];int custom=notice_read(db,title,message);sqlite3_close(db);
  printf("Status: 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n{\"state\":\"active\",\"grace_until\":\"%04d-%02d-%02d\"",grace.year,grace.month,grace.day);
  if(custom){fputs(",\"grace_title\":",stdout);json_text(title);fputs(",\"grace_message\":",stdout);json_text(message);}
  puts("}");return 0;
 }
 sqlite3_close(db);
 if(state==NF_NET_UNKNOWN&&mac[0]){
  printf("Status: 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n{\"state\":\"unknown\",\"mac\":");
  json_text(mac);puts("}");return 0;
 }
 static const char *names[]={"unknown","pending","blocked","free","active","expired","random_mac"};
 return state<NF_NET_UNKNOWN||state>NF_NET_RANDOM_MAC?reply(503,"Service Unavailable","unavailable"):reply(200,"OK",names[state]);
}
