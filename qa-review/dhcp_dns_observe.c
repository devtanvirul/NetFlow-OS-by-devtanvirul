/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "dhcp_dns_observe.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "socket_holder_review.h"
struct bindings {unsigned tcp,udp,dhcp;unsigned long long inode[9];};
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
  unsigned long long inode=0;
  int used=0;
  /* Kernel socket table: after state, queue/timer/retransmit/uid/timeout/inode. */
  if(sscanf(line," %*u: %*s %*s %*s %*s %*s %*s %*s %*s %llu%n",&inode,&used)!=1||
     !inode||used<=0||!isspace((unsigned char)line[used]))goto done;
  if(p==67){
   if(!udp||a||b->dhcp++)goto done;
   b->inode[8]=inode;
  }else if(p==53){
   unsigned bit=zone(a,guest),*mask=udp?&b->udp:&b->tcp;
   if(!bit||(*mask&bit))goto done;
   *mask|=bit;
   unsigned index=0;while((1u<<index)!=bit)index++;
   b->inode[index+(udp?4u:0u)]=inode;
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
static int equal(const struct bindings *a,const struct bindings *b){
 return a->tcp==b->tcp&&a->udp==b->udp&&a->dhcp==b->dhcp&&
        !memcmp(a->inode,b->inode,sizeof a->inode);
}
int nf_dhcp_dns_bindings_observe(int guest,int64_t end_ms){
 if((guest!=0&&guest!=1)||end_ms<=0)return 0;
 struct bindings a={0},b={0};
 return collect(guest,&a,end_ms)&&collect(guest,&b,end_ms)&&
        equal(&a,&b)&&before(end_ms);
}

#ifdef SYS_pidfd_open
static int alive(int fd){
 struct pollfd p={.fd=fd,.events=POLLIN};
 return poll(&p,1,0)==0;
}
static int same_namespace(int proc){
 struct stat a,b;
 return !fstatat(proc,"ns/net",&a,0)&&!stat("/proc/self/ns/net",&b)&&
        a.st_dev==b.st_dev&&a.st_ino==b.st_ino;
}
static int holds(int proc,const struct bindings *b,int64_t end){
 int fd=openat(proc,"fd",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0)return 0;
 DIR *dir=fdopendir(fd);
 if(!dir){close(fd);return 0;}
 unsigned need=0,seen=0,count=0;int ok=0;
 for(unsigned i=0;i<9;i++)if(b->inode[i])need|=1u<<i;
 for(;;){
  if(!before(end))break;
  errno=0;struct dirent *entry=readdir(dir);
  if(!entry){ok=!errno&&seen==need;break;}
  if(++count>4096)break;
  if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
  if(!entry->d_name[0]||strspn(entry->d_name,"0123456789")!=strlen(entry->d_name))break;
  char target[256];
  ssize_t n=readlinkat(fd,entry->d_name,target,sizeof target-1);
  if(n<0||(size_t)n>=sizeof target-1)break;
  target[n]=0;
  if(strncmp(target,"socket:[",8))continue;
  unsigned long long inode=0;int used=0;
  if(sscanf(target,"socket:[%llu]%n",&inode,&used)!=1||!inode||used!=n)break;
  for(unsigned i=0;i<9;i++)if(b->inode[i]==inode)seen|=1u<<i;
 }
 closedir(dir);return ok&&before(end);
}
#endif
static int owned_observe(pid_t pid,int guest,int64_t end_ms,int exclusive){
 if(pid<=1||(guest!=0&&guest!=1)||!before(end_ms))return 0;
#ifndef SYS_pidfd_open
 (void)exclusive;return 0;
#else
 int pf=(int)syscall(SYS_pidfd_open,pid,0);
 if(pf<0)return 0;
 char path[64];int ok=0,proc=-1;
 if(!alive(pf)||snprintf(path,sizeof path,"/proc/%ld",(long)pid)<=0)goto done;
 proc=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(proc<0||!alive(pf)||!same_namespace(proc))goto done;
 struct bindings a={0},b={0};
 if(!collect(guest,&a,end_ms)||!holds(proc,&a,end_ms)||!alive(pf))goto done;
 nf_socket_holder wanted[9];unsigned count=0;
 for(unsigned i=0;i<9;i++)if(a.inode[i])wanted[count++]=(nf_socket_holder){a.inode[i],pid};
 if(exclusive&&!nf_socket_holders_observe(wanted,count,end_ms))goto done;
 if(!collect(guest,&b,end_ms)||!equal(&a,&b)||!holds(proc,&b,end_ms)||!alive(pf))goto done;
 if(exclusive&&!nf_socket_holders_observe(wanted,count,end_ms))goto done;
 struct bindings final={0};
 ok=collect(guest,&final,end_ms)&&equal(&b,&final)&&holds(proc,&final,end_ms)&&
    same_namespace(proc)&&alive(pf)&&before(end_ms);
 done:if(proc>=0)close(proc);close(pf);return ok;
#endif
}
int nf_dhcp_dns_owned_observe(pid_t pid,int guest,int64_t end){
 return owned_observe(pid,guest,end,0);
}
int nf_dhcp_dns_exclusive_observe(pid_t pid,int guest,int64_t end){
 return owned_observe(pid,guest,end,1);
}
