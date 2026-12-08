#include "enforce.h"
#include <assert.h>
#include <string.h>
#include <stdlib.h>
static int call(const char *verb,const char *mac,void *p){int *n=p;assert(((*n==0)&&!strcmp(verb,"deauth")&&!strcmp(mac,"02:00:00:00:00:03"))||((*n==1)&&!strcmp(verb,"auth")&&!strcmp(mac,"02:00:00:00:00:01")));(*n)++;return 1;}
static char *render(const nf_binding *b,size_t n){FILE *f=tmpfile();assert(f);assert(nf_nft_render(f,"pppoe-wan","192.0.2.1",b,n));assert(!fflush(f));long len=ftell(f);assert(len>0&&len<65536);rewind(f);char *s=calloc((size_t)len+1,1);assert(s&&fread(s,1,(size_t)len,f)==(size_t)len);fclose(f);return s;}
int main(void){nf_binding b[]={{{"02:00:00:00:00:01",1,10000,2000,30},"192.0.2.2"},{{"02:00:00:00:00:02",1,10000,2000,1},"192.0.2.3"},{{"02:00:00:00:00:04",2,0,0,30},"192.0.2.4"}};
 char *s=render(b,3);assert(strstr(s,"ether saddr . ip saddr @u_1"));assert(strstr(s,"ip daddr @d_1"));assert(strstr(s,"250000 bytes/second"));assert(strstr(s,"1250000 bytes/second"));assert(strstr(s,"192.0.2.3 timeout 1s"));assert(strstr(s,"ct state { established, related } jump download"));assert(strstr(s,"meta ibrname \"br-subscriber\" drop"));assert(!strstr(s,"flush ruleset"));assert(!strstr(s,"limit rate over 0"));assert(strstr(s,"add counter inet nf_guard up_1"));free(s);
 s=render(NULL,0);assert(strstr(s,"upload drop")&&!strstr(s,"add element"));free(s);
 FILE *f=tmpfile();assert(f);assert(!nf_nft_render(f,"wan\";flush ruleset","192.0.2.1",b,3));assert(!nf_nft_render(f,"wan","bad",b,3));strcpy(b[1].ip,b[0].ip);assert(!nf_nft_render(f,"wan","192.0.2.1",b,3));strcpy(b[1].ip,"192.0.2.3");b[1].grant.up_kbps=1;assert(!nf_nft_render(f,"wan","192.0.2.1",b,3));b[1].grant.up_kbps=2000;assert(ftell(f)==0);fclose(f);
 nf_grant g[]={b[0].grant,b[1].grant};nf_nds_client c[]={{"02:00:00:00:00:01",0},{"02:00:00:00:00:02",1},{"02:00:00:00:00:03",1}};int n=0;assert(nf_nds_sync(g,2,c,3,call,&n)&&n==2);c[0].mac[1]='3';assert(!nf_nds_sync(g,2,c,3,call,&n)&&n==2);puts("nft batch and openNDS adapter tests passed");return 0;}
