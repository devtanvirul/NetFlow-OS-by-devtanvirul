#include "nds_adapter.h"
#include <assert.h>
#include <string.h>
#define ROW(mac,ip,state) "\"" mac "\":{\"mac\":\"" mac "\",\"ip\":\"" ip "\",\"state\":\"" state "\",\"gatewayaddress\":\"192.0.2.1:2050\",\"version\":\"11.2.0\"}"
#define M1 "02:00:00:00:00:01"
#define M2 "02:00:00:00:00:02"
#define M3 "02:00:00:00:00:03"
static const char good[]="{\"client_list_length\":\"3\",\"clients\":{" ROW(M1,"192.0.2.2","Preauthenticated") "," ROW(M2,"192.0.2.3","Authenticated") "," ROW(M3,"192.0.2.4","Authenticated") "}}\n";
static int parse(const char *s,nf_nds_observed *c,size_t *n){return nf_nds_parse(s,strlen(s),"192.0.2.1",c,254,n);}
int main(void){
 nf_nds_observed c[254];nf_nds_action a[254];size_t n,k;
 memset(c,0xa5,sizeof c);
 assert(parse(good,c,&n)&&n==3);
 for(size_t i=0;i<n;i++)assert(c[i].ip[15]==0);
 nf_binding b[]={{{M1,1,0,0,30},"192.0.2.2"},{{M3,3,0,0,30},"192.0.2.5"}};
 assert(nf_nds_plan(b,2,c,n,12,a,254,&k)&&k==3);
 assert(!a[0].authenticate&&!strcmp(a[0].mac,M2));
 assert(!a[1].authenticate&&!strcmp(a[1].mac,M3));
 assert(a[2].authenticate&&!strcmp(a[2].mac,M1));
 assert(nf_nds_plan(b,2,c,n,30,a,254,&k)&&k==2);
 assert(!nf_nds_plan(b,2,c,n,12,a,1,&k));
 assert(parse("{\"client_list_length\":\"0\",\"clients\":{}}\n",c,&n)&&!n);
 assert(!parse("{\"client_list_length\":\"0\",\"clients\":{},\"trusted\":[]}",c,&n));
 assert(!parse("{\"client_list_length\":\"2\",\"clients\":{" ROW(M1,"192.0.2.2","Authenticated") "}}",c,&n));
 assert(!parse("{\"client_list_length\":\"1\",\"clients\":{" ROW(M1,"192.0.2.2","Trusted") "}}",c,&n));
 assert(!nf_nds_parse(good,strlen(good),"10.77.30.1",c,254,&n));
 char old[sizeof good];memcpy(old,good,sizeof good);
 char *version=strstr(old,"11.2.0");assert(version);memcpy(version,"10.3.1",6);
 assert(!parse(old,c,&n));
 assert(!parse("ndsctl thread is busy, please try later.\n",c,&n));
 puts("PASS: pinned openNDS JSON, exact MAC/IP grants, revocation first, expiry, malformed/trusted rejection");return 0;
}
