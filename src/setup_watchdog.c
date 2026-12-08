/* Independent rollback for private staged files only. Never reloads services. */
#define _GNU_SOURCE
#include "config_journal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifndef NF_STAGE_DIR
#define NF_STAGE_DIR "/etc/netflow/setup-stage"
#endif
int main(void){
#ifndef NF_HOST_TEST
 if(geteuid()!=0)return 1;
#endif
 umask(077);
 int d=open(NF_STAGE_DIR,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
 if(d<0)return 1;
 struct stat st;
 if(fstat(d,&st)||st.st_uid!=geteuid()||(st.st_mode&0777)!=0700){close(d);return 1;}
 int w=openat(d,"watchdog.lock",O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);
 if(w<0||fstat(w,&st)||!S_ISREG(st.st_mode)||st.st_uid!=geteuid()||st.st_nlink!=1||
    (st.st_mode&0777)!=0600||flock(w,LOCK_EX|LOCK_NB)){if(w>=0)close(w);close(d);return 1;}
 int first=1,ok=1;
 for(;;){
  if(flock(d,LOCK_EX|LOCK_NB)==0){
   if(first){ok=nf_multi_recover(d);first=0;}
   else {struct timespec now;int64_t t=clock_gettime(CLOCK_MONOTONIC,&now)?-1:(int64_t)now.tv_sec;
    ok=nf_multi_poll(d,t)>=0;}
   if(flock(d,LOCK_UN))ok=0;
   if(!ok)break;
  }else if(errno!=EWOULDBLOCK&&errno!=EAGAIN)break;
  struct timespec pause={1,0};while(nanosleep(&pause,&pause)&&errno==EINTR){}
 }
 close(w);close(d);fputs("netflow: staged rollback watchdog failed\n",stderr);return 1;
}
