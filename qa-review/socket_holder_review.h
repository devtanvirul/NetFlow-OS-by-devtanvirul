/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_SOCKET_HOLDER_REVIEW_H
#define NF_SOCKET_HOLDER_REVIEW_H
/* Internal to Linux review observers. Caller has a stable socket inventory
 * and live pidfd-backed owners. Scan visible thread FD tables, even outside
 * the socket's netns (an inherited FD can cross a netns boundary).
 * No claim about hidden tasks, SCM_RIGHTS in flight, kernel references,
 * future transfers, or atomicity. Independent visibility/containment required.
 * All unreadable or ambiguous tables fail closed. No output or mutation. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
typedef struct {unsigned long long inode;pid_t owner;} nf_socket_holder;
static int nf_holder_before(int64_t end){
 struct timespec t;
 return !clock_gettime(CLOCK_MONOTONIC,&t)&&(int64_t)t.tv_sec*1000+t.tv_nsec/1000000<end;
}
static int nf_holder_number(const char *s){
 if(!*s||strspn(s,"0123456789")!=strlen(s))return 0;
 char *e;errno=0;long n=strtol(s,&e,10);
 return !errno&&!*e&&n>0&&n<=INT_MAX?(int)n:0;
}
static int nf_holder_fd_scan(int task,pid_t owner,const nf_socket_holder *a,unsigned count,
                             unsigned *seen,unsigned *total,int64_t end){
 int fd=openat(task,"fd",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0)return 0;
 DIR *dir=fdopendir(fd);if(!dir){close(fd);return 0;}
 unsigned local=0;int ok=0;
 for(;;){
  if(!nf_holder_before(end))break;
  errno=0;struct dirent *e=readdir(dir);
  if(!e){ok=!errno;break;}
  if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
  if(++local>4096||++*total>65536||!*e->d_name||
     strspn(e->d_name,"0123456789")!=strlen(e->d_name))break;
  char link[4096];ssize_t n=readlinkat(fd,e->d_name,link,sizeof link-1);
  if(n<0||(size_t)n>=sizeof link-1)break;
  link[n]=0;
  if(strncmp(link,"socket:[",8))continue;
  unsigned long long inode=0;int used=0;
  if(sscanf(link,"socket:[%llu]%n",&inode,&used)!=1||used!=n||!inode)break;
  unsigned i=0;while(i<count&&a[i].inode!=inode)i++;
  if(i<count){if(a[i].owner!=owner)break;*seen|=1u<<i;}
 }
 closedir(dir);return ok&&nf_holder_before(end);
}
static int nf_holder_tasks(int proc,const char *name,pid_t owner,const nf_socket_holder *a,
                           unsigned count,unsigned *seen,unsigned *tasks,unsigned *total,int64_t end){
 int p=openat(proc,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(p<0)return 0;
 int fd=openat(p,"task",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0){close(p);return 0;}
 DIR *dir=fdopendir(fd);if(!dir){close(fd);close(p);return 0;}
 int ok=0;unsigned local=0;
 for(;;){
  if(!nf_holder_before(end))break;
  errno=0;struct dirent *e=readdir(dir);
  if(!e){ok=!errno&&local;break;}
  if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
  if(!nf_holder_number(e->d_name)||++local>4096||++*tasks>4096)break;
  int task=openat(fd,e->d_name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  if(task<0)break;
  int valid=nf_holder_fd_scan(task,owner,a,count,seen,total,end);
  close(task);if(!valid)break;
 }
 closedir(dir);close(p);return ok&&nf_holder_before(end);
}
static int nf_socket_holders_observe(const nf_socket_holder *a,unsigned count,int64_t end){
 if(geteuid()!=0||!a||!count||count>9||!nf_holder_before(end))return 0;
 for(unsigned i=0;i<count;i++){
  if(!a[i].inode||a[i].owner<=1)return 0;
  for(unsigned j=0;j<i;j++)if(a[i].inode==a[j].inode)return 0;
 }
 int proc=open("/proc",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(proc<0)return 0;
 struct statfs fs;struct stat self,init;
 if(fstatfs(proc,&fs)||fs.f_type!=PROC_SUPER_MAGIC||
    fstatat(proc,"self/ns/pid",&self,0)||fstatat(proc,"1/ns/pid",&init,0)||
    self.st_dev!=init.st_dev||self.st_ino!=init.st_ino){close(proc);return 0;}
 int fd=openat(proc,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
 if(fd<0){close(proc);return 0;}
 DIR *dir=fdopendir(fd);if(!dir){close(fd);close(proc);return 0;}
 unsigned processes=0,tasks=0,total=0,seen=0;int ok=0;
 for(;;){
  if(!nf_holder_before(end))break;
  errno=0;struct dirent *e=readdir(dir);
  if(!e){ok=!errno&&seen==((1u<<count)-1);break;}
  if(!*e->d_name||strspn(e->d_name,"0123456789")!=strlen(e->d_name))continue;
  int pid=nf_holder_number(e->d_name);
  if(!pid||++processes>4096||
     !nf_holder_tasks(proc,e->d_name,(pid_t)pid,a,count,&seen,&tasks,&total,end))break;
 }
 closedir(dir);close(proc);return ok&&nf_holder_before(end);
}
#endif
