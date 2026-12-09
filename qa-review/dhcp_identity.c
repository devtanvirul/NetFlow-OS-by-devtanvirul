/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "dhcp_identity.h"
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
static int before(int64_t end){
 struct timespec t;
 return !clock_gettime(CLOCK_MONOTONIC,&t)&&(int64_t)t.tv_sec*1000+t.tv_nsec/1000000<end;
}
static int same(const struct stat *a,const struct stat *b){
 return a->st_dev==b->st_dev&&a->st_ino==b->st_ino;
}
static int alive(int fd){
 struct pollfd p={.fd=fd,.events=POLLIN};
 return poll(&p,1,0)==0;
}
/* /proc/PID/stat field 22, after the last ')' of the comm field.
 * PID + start ticks identifies a sampled instance, not a cryptographic ID. */
static int start_ticks(int dir,uint64_t *out){
 char buf[4096];
 int fd=openat(dir,"stat",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0)return 0;
 ssize_t n=read(fd,buf,sizeof buf-1);close(fd);
 if(n<=0||(size_t)n>=sizeof buf-1||memchr(buf,0,(size_t)n))return 0;
 buf[n]=0;
 char *p=strrchr(buf,')');
 if(!p||p[1]!=' ')return 0;
 p+=2;
 for(unsigned field=3;field<22;field++){
  p=strchr(p,' ');
  if(!p||!p[1])return 0;
  p++;
 }
 if(*p<'0'||*p>'9')return 0;
 char *end=NULL;errno=0;unsigned long long ticks=strtoull(p,&end,10);
 if(errno||!end||*end!=' '||!ticks||ticks>(UINT64_MAX>>22))return 0;
 *out=(uint64_t)ticks;return 1;
}
static int generation(pid_t pid,const char *exe,int64_t end_ms,uint64_t *out){
 if(!out)return 0;
 *out=0;
 if(pid<=1||(uint64_t)pid>=((uint64_t)1<<22)||!before(end_ms))return 0;
#ifndef SYS_pidfd_open
 return 0;
#else
 int pf=(int)syscall(SYS_pidfd_open,pid,0);
 if(pf<0)return 0;
 int ok=0,dir=-1,expected=-1;
 char path[64];
 struct stat want,actual,ns,own,again;
 if(!alive(pf)||snprintf(path,sizeof path,"/proc/%ld",(long)pid)<=0)goto done;
 dir=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 expected=open(exe,O_PATH|O_NOFOLLOW|O_CLOEXEC);
 if(dir<0||expected<0||fstat(expected,&want)||!S_ISREG(want.st_mode)||
    want.st_uid!=0||(want.st_mode&022)||!(want.st_mode&0111))goto done;
 uint64_t ticks=0;
 for(unsigned pass=0;pass<2;pass++){
  uint64_t current=0;
  if(!before(end_ms)||!alive(pf)||fstatat(dir,"exe",&actual,0)||
     !same(&want,&actual)||fstatat(dir,"ns/net",&ns,0)||
     stat("/proc/self/ns/net",&own)||!same(&ns,&own)||
     stat(exe,&again)||!same(&want,&again)||!start_ticks(dir,&current)||
     (pass&&ticks!=current)||!alive(pf))goto done;
  ticks=current;
 }
 ok=before(end_ms)&&alive(pf);
 if(ok)*out=(ticks<<22)|(uint64_t)pid;
 done:
 if(expected>=0)close(expected);
 if(dir>=0)close(dir);
 close(pf);return ok;
#endif
}
int nf_dnsmasq_generation(pid_t pid,int64_t end,uint64_t *out){
 return generation(pid,"/usr/sbin/dnsmasq",end,out);
}
int nf_opennds_generation(pid_t pid,int64_t end,uint64_t *out){
#ifdef NF_NDS_GENERATION_FIXTURE
 return generation(pid,"/usr/bin/sleep",end,out);
#else
 return generation(pid,"/usr/bin/opennds",end,out);
#endif
}
int nf_dnsmasq_identity(pid_t pid,int64_t end){
 uint64_t g;return nf_dnsmasq_generation(pid,end,&g);
}
int nf_uhttpd_generation(pid_t pid,int64_t end,uint64_t *out){
#ifdef NF_WEB_GENERATION_FIXTURE
 return generation(pid,"/usr/bin/python3.12",end,out);
#else
 return generation(pid,"/usr/sbin/uhttpd",end,out);
#endif
}
