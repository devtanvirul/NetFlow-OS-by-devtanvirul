/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "web_listener_observe.h"
#include "listener_policy.h"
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
struct web_sockets {unsigned mask;unsigned long long inode[2];};
static int before(int64_t end){
 struct timespec t;
 return !clock_gettime(CLOCK_MONOTONIC,&t)&&(int64_t)t.tv_sec*1000+t.tv_nsec/1000000<end;
}
static int hex(const char *s,size_t n,unsigned long *v){
 if(strlen(s)!=n)return 0;
 for(size_t i=0;i<n;i++)if(!isxdigit((unsigned char)s[i]))return 0;
 *v=strtoul(s,NULL,16);return 1;
}
static int scan(const char *path,int ipv6,struct web_sockets *s,int64_t end){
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
  if(a!=(unsigned long)(p==443?admin.s_addr:portal.s_addr)||(s->mask&bit))goto done;
  unsigned long long inode=0;int used=0;
  if(sscanf(line," %*u: %*s %*s %*s %*s %*s %*s %*s %*s %llu%n",&inode,&used)!=1||
     !inode||used<=0||!isspace((unsigned char)line[used]))goto done;
  s->mask|=bit;s->inode[bit==1?0:1]=inode;
 }
 ok=feof(f)&&!ferror(f)&&before(end);
 done:fclose(f);return ok;
}
static int collect(struct web_sockets *s,int64_t end){
 memset(s,0,sizeof *s);
 return scan("/proc/net/tcp",0,s,end)&&scan("/proc/net/tcp6",1,s,end);
}
static int equal(const struct web_sockets *a,const struct web_sockets *b){
 return a->mask==b->mask&&a->inode[0]==b->inode[0]&&a->inode[1]==b->inode[1];
}
int nf_web_listener_observe(int ready,int64_t end_ms){
 struct web_sockets a,b;
 if((ready!=0&&ready!=1)||end_ms<=0)return 0;
 return collect(&a,end_ms)&&collect(&b,end_ms)&&equal(&a,&b)&&a.mask==(ready?3u:0u)&&before(end_ms);
}
#ifdef SYS_pidfd_open
static int alive(int fd){struct pollfd p={.fd=fd,.events=POLLIN};return poll(&p,1,0)==0;}
static int holds(int proc,unsigned long long want,unsigned long long other,int64_t end){
 int fd=openat(proc,"fd",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0)return 0;
 DIR *d=fdopendir(fd);if(!d){close(fd);return 0;}
 unsigned count=0;int found=0,ok=0;
 struct stat ns,own;
 if(fstatat(proc,"ns/net",&ns,0)||stat("/proc/self/ns/net",&own)||
    ns.st_dev!=own.st_dev||ns.st_ino!=own.st_ino)goto done;
 for(;;){
  if(!before(end))break;
  errno=0;struct dirent *e=readdir(d);
  if(!e){ok=!errno&&found;break;}
  if(++count>4096)break;
  if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
  if(!e->d_name[0]||strspn(e->d_name,"0123456789")!=strlen(e->d_name))break;
  char link[256];ssize_t n=readlinkat(fd,e->d_name,link,sizeof link-1);
  if(n<0||(size_t)n>=sizeof link-1)break;
  link[n]=0;if(strncmp(link,"socket:[",8))continue;
  unsigned long long inode=0;int used=0;
  if(sscanf(link,"socket:[%llu]%n",&inode,&used)!=1||used!=n||!inode||inode==other)break;
  if(inode==want)found=1;
 }
 done:closedir(d);return ok&&before(end);
}
#endif
static int owned(pid_t admin,pid_t portal,int64_t end,int exclusive){
 if(admin<=1||portal<=1||admin==portal||!before(end))return 0;
#ifndef SYS_pidfd_open
 (void)exclusive;return 0;
#else
 pid_t p[2]={admin,portal};int pidfd[2]={-1,-1},proc[2]={-1,-1},ok=0;
 for(unsigned j=0;j<2;j++){
  char path[64];pidfd[j]=(int)syscall(SYS_pidfd_open,p[j],0);
  if(pidfd[j]<0||!alive(pidfd[j])||snprintf(path,sizeof path,"/proc/%ld",(long)p[j])<=0)goto done;
  proc[j]=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  if(proc[j]<0||!alive(pidfd[j]))goto done;
 }
 struct web_sockets a,b;
 if(!collect(&a,end)||a.mask!=3||a.inode[0]==a.inode[1])goto done;
 for(unsigned j=0;j<2;j++)if(!holds(proc[j],a.inode[j],a.inode[1-j],end)||!alive(pidfd[j]))goto done;
 nf_socket_holder wanted[2]={{a.inode[0],admin},{a.inode[1],portal}};
 if(exclusive&&!nf_socket_holders_observe(wanted,2,end))goto done;
 if(!collect(&b,end)||!equal(&a,&b))goto done;
 for(unsigned j=0;j<2;j++)if(!holds(proc[j],b.inode[j],b.inode[1-j],end)||!alive(pidfd[j]))goto done;
 if(exclusive&&!nf_socket_holders_observe(wanted,2,end))goto done;
 struct web_sockets final;
 if(!collect(&final,end)||!equal(&b,&final))goto done;
 for(unsigned j=0;j<2;j++)if(!holds(proc[j],final.inode[j],final.inode[1-j],end)||!alive(pidfd[j]))goto done;
 ok=before(end);
 done:for(unsigned j=0;j<2;j++){if(proc[j]>=0)close(proc[j]);if(pidfd[j]>=0)close(pidfd[j]);}
 return ok;
#endif
}
int nf_web_listener_owned(pid_t admin,pid_t portal,int64_t end){
 return owned(admin,portal,end,0);
}
int nf_web_listener_exclusive(pid_t admin,pid_t portal,int64_t end){
 return owned(admin,portal,end,1);
}
