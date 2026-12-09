/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "dhcp_identity.h"
#include <fcntl.h>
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
int nf_dnsmasq_identity(pid_t pid,int64_t end_ms){
 if(pid<=1||!before(end_ms))return 0;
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
 expected=open("/usr/sbin/dnsmasq",O_PATH|O_NOFOLLOW|O_CLOEXEC);
 if(dir<0||expected<0||fstat(expected,&want)||!S_ISREG(want.st_mode)||
    want.st_uid!=0||(want.st_mode&022)||!(want.st_mode&0111))goto done;
 for(unsigned pass=0;pass<2;pass++){
  if(!before(end_ms)||!alive(pf)||fstatat(dir,"exe",&actual,0)||
     !same(&want,&actual)||fstatat(dir,"ns/net",&ns,0)||
     stat("/proc/self/ns/net",&own)||!same(&ns,&own)||
     stat("/usr/sbin/dnsmasq",&again)||!same(&want,&again)||
     !alive(pf))goto done;
 }
 ok=before(end_ms)&&alive(pf);
 done:
 if(expected>=0)close(expected);
 if(dir>=0)close(dir);
 close(pf);return ok;
#endif
}
