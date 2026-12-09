/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "web_listener_observe.h"
#include "listener_policy.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
static int before(int64_t end){
 struct timespec t;
 return !clock_gettime(CLOCK_MONOTONIC,&t)&&(int64_t)t.tv_sec*1000+t.tv_nsec/1000000<end;
}
static int hex(const char *s,size_t n,unsigned long *v){
 if(strlen(s)!=n)return 0;
 for(size_t i=0;i<n;i++)if(!isxdigit((unsigned char)s[i]))return 0;
 *v=strtoul(s,NULL,16);return 1;
}
static int scan(const char *path,int ipv6,unsigned *mask,int64_t end){
 if(!before(end))return 0;
 FILE *f=fopen(path,"r");
 if(!f)return 0;
 char line[512];int ok=0;
 struct in_addr admin,portal;
 if(inet_pton(AF_INET,NF_ADMIN_ADDR,&admin)!=1||inet_pton(AF_INET,NF_PORTAL_ADDR,&portal)!=1)goto done;
 if(!fgets(line,sizeof line,f)||!strchr(line,'\n')||!strstr(line,"local_address"))goto done;
 unsigned count=0;
 while(fgets(line,sizeof line,f)){
  if(++count>4096||!before(end)||!strchr(line,'\n'))goto done;
  char addr[33],port[5],remote[33],rp[5],state[3];
  unsigned slot;unsigned long p,st,a;
  if(sscanf(line," %u: %32[0-9A-Fa-f]:%4[0-9A-Fa-f] %32[0-9A-Fa-f]:%4[0-9A-Fa-f] %2[0-9A-Fa-f]",&slot,addr,port,remote,rp,state)!=6||
     strlen(addr)!=(ipv6?32u:8u)||strlen(remote)!=(ipv6?32u:8u)||
     !hex(port,4,&p)||!hex(rp,4,&a)||!hex(state,2,&st))goto done;
  if(st!=10||(p!=443&&p!=8080))continue;
  if(ipv6||!hex(addr,8,&a))goto done;
  unsigned bit=p==443?1u:2u;
  if(a!=(unsigned long)(p==443?admin.s_addr:portal.s_addr)||(*mask&bit))goto done;
  *mask|=bit;
 }
 ok=feof(f)&&!ferror(f)&&before(end);
 done:fclose(f);return ok;
}
static int collect(unsigned *mask,int64_t end){
 *mask=0;
 return scan("/proc/net/tcp",0,mask,end)&&scan("/proc/net/tcp6",1,mask,end);
}
int nf_web_listener_observe(int ready,int64_t end_ms){
 unsigned a,b;
 if((ready!=0&&ready!=1)||end_ms<=0)return 0;
 return collect(&a,end_ms)&&collect(&b,end_ms)&&a==b&&a==(ready?3u:0u)&&before(end_ms);
}
