/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "dhcp_dns_observe.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
struct bindings {unsigned tcp,udp,dhcp;};
static int before(int64_t end){
 struct timespec t;
 return !clock_gettime(CLOCK_MONOTONIC,&t)&&(int64_t)t.tv_sec*1000+t.tv_nsec/1000000<end;
}
static int hex(const char *s,size_t n,unsigned long *v){
 if(strlen(s)!=n)return 0;
 for(size_t i=0;i<n;i++)if(!isxdigit((unsigned char)s[i]))return 0;
 *v=strtoul(s,NULL,16);return 1;
}
static unsigned zone(unsigned long a,int guest){
 const char *const names[]={"192.168.1.1","10.77.30.1","10.77.31.1","127.0.0.1"};
 for(unsigned i=0;i<4;i++){
  struct in_addr want;
  if(inet_pton(AF_INET,names[i],&want)!=1)return 0;
  if(a==want.s_addr)return i==2&&!guest?0:1u<<i;
 }
 return 0;
}
static int scan(const char *path,int ipv6,int udp,int guest,struct bindings *b,int64_t end){
 if(!before(end))return 0;
 FILE *f=fopen(path,"r");
 if(!f)return 0;
 char line[512];int ok=0;
 if(!fgets(line,sizeof line,f)||!strchr(line,'\n')||!strstr(line,"local_address"))goto done;
 unsigned count=0;
 while(fgets(line,sizeof line,f)){
  if(++count>4096||!before(end)||!strchr(line,'\n'))goto done;
  char addr[33],port[5],remote[33],rp[5],state[3];
  unsigned slot;unsigned long p,st,a;
  if(sscanf(line," %u: %32[0-9A-Fa-f]:%4[0-9A-Fa-f] %32[0-9A-Fa-f]:%4[0-9A-Fa-f] %2[0-9A-Fa-f]",&slot,addr,port,remote,rp,state)!=6||
     strlen(addr)!=(ipv6?32u:8u)||strlen(remote)!=(ipv6?32u:8u)||
     !hex(port,4,&p)||!hex(rp,4,&a)||!hex(state,2,&st))goto done;
  if(p!=53&&(!udp||(p!=67&&p!=547)))continue;
  if(!udp&&st!=10)continue;
  /* A connected UDP socket on a service port is not an approved bind. */
  if(ipv6||!hex(addr,8,&a)||(udp&&st!=7))goto done;
  if(p==67){
   if(!udp||a||b->dhcp++)goto done;
  }else if(p==53){
   unsigned bit=zone(a,guest),*mask=udp?&b->udp:&b->tcp;
   if(!bit||(*mask&bit))goto done;
   *mask|=bit;
  }else goto done;
 }
 ok=feof(f)&&!ferror(f)&&before(end);
 done:fclose(f);return ok;
}
static int collect(int guest,struct bindings *b,int64_t end){
 unsigned required=guest?7u:3u;
 return scan("/proc/net/tcp",0,0,guest,b,end)&&scan("/proc/net/tcp6",1,0,guest,b,end)&&
        scan("/proc/net/udp",0,1,guest,b,end)&&scan("/proc/net/udp6",1,1,guest,b,end)&&
        (b->tcp&required)==required&&(b->udp&required)==required&&b->dhcp==1;
}
int nf_dhcp_dns_bindings_observe(int guest,int64_t end_ms){
 if((guest!=0&&guest!=1)||end_ms<=0)return 0;
 struct bindings a={0},b={0};
 return collect(guest,&a,end_ms)&&collect(guest,&b,end_ms)&&
        a.tcp==b.tcp&&a.udp==b.udp&&a.dhcp==b.dhcp&&before(end_ms);
}
