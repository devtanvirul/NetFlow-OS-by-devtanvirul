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
 nf_date grace={0};nf_net_state state=nf_portal_info(db,nf_kernel_resolve,NULL,env("REMOTE_ADDR"),request,(int64_t)time(NULL),&grace);sqlite3_close(db);
 if(state==NF_NET_ACTIVE&&nf_date_valid(grace)){
  printf("Status: 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n{\"state\":\"active\",\"grace_until\":\"%04d-%02d-%02d\"}\n",grace.year,grace.month,grace.day);return 0;
 }
 static const char *names[]={"unknown","pending","blocked","free","active","expired"};
 return state<NF_NET_UNKNOWN||state>NF_NET_EXPIRED?reply(503,"Service Unavailable","unavailable"):reply(200,"OK",names[state]);
}
