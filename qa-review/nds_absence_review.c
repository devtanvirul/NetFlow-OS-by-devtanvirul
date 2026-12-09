/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "nds_absence_review.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>
#ifdef NF_NDS_ABSENCE_FIXTURE
#define EXECUTABLE "/usr/bin/sleep"
#else
#define EXECUTABLE "/usr/bin/opennds"
#endif
static int before(int64_t end){
 struct timespec t;
 return !clock_gettime(CLOCK_MONOTONIC,&t)&&(int64_t)t.tv_sec*1000+t.tv_nsec/1000000<end;
}
static int same(const struct stat *a,const struct stat *b){
 return a->st_dev==b->st_dev&&a->st_ino==b->st_ino;
}
/* Linux PF_KTHREAD; never assume that a missing exe means a stopped
 * userspace process (including an unreaped zombie/thread-group leader). */
static int kernel_thread(int dir){
 int fd=openat(dir,"stat",O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
 if(fd<0)return 0;
 char buf[4096];ssize_t n=read(fd,buf,sizeof buf-1);close(fd);
 if(n<=0||(size_t)n>=sizeof buf-1||memchr(buf,0,(size_t)n))return 0;
 buf[n]=0;char *p=strrchr(buf,')');
 unsigned long flags=0;char state;
 return p&&p[1]==' '&&sscanf(p+2,"%c %*d %*d %*d %*d %*d %lu",&state,&flags)==2&&
        (flags&0x00200000UL)!=0;
}
static int inspect(int proc,const char *name,const char *expected,const struct stat *want,int64_t end){
 int dir=openat(proc,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(dir<0)return errno==ENOENT&&before(end);
 struct stat exe;int ok=0;
 if(fstatat(dir,"exe",&exe,0)){
  if(errno==ENOENT&&kernel_thread(dir))ok=1;
  goto done;
 }
 if(same(want,&exe))goto done;
 char path[4096];
 ssize_t n=readlinkat(dir,"exe",path,sizeof path-1);
 if(n<=0||(size_t)n>=sizeof path-1)goto done;
 path[n]=0;
 size_t length=strlen(expected);
 if(!strcmp(path,expected)||(!strncmp(path,expected,length)&&!strcmp(path+length," (deleted)")))goto done;
 /* Avoid accepting an exe transition while sampling the same process. */
 struct stat again;
 if(fstatat(dir,"exe",&again,0)||!same(&exe,&again))goto done;
 ok=1;
 done:close(dir);return ok&&before(end);
}
static int scan(int proc,const char *expected,const struct stat *want,int64_t end){
 int fd=openat(proc,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
 if(fd<0)return 0;
 DIR *d=fdopendir(fd);
 if(!d){close(fd);return 0;}
 unsigned count=0;int ok=0;
 for(;;){
  if(!before(end))break;
  errno=0;struct dirent *entry=readdir(d);
  if(!entry){ok=!errno;break;}
  if(++count>4096)break;
  if(!entry->d_name[0]||strspn(entry->d_name,"0123456789")!=strlen(entry->d_name))continue;
  if(!inspect(proc,entry->d_name,expected,want,end))break;
 }
 closedir(d);return ok&&before(end);
}
static int absence(const char *expected,int64_t end){
 if(geteuid()!=0||!before(end))return 0;
 int proc=open("/proc",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 int file=open(expected,O_PATH|O_NOFOLLOW|O_CLOEXEC);
 struct statfs fs;struct stat want,self,init,again;
 int ok=proc>=0&&file>=0&&!fstatfs(proc,&fs)&&fs.f_type==PROC_SUPER_MAGIC&&
  !fstat(file,&want)&&S_ISREG(want.st_mode)&&want.st_uid==0&&!(want.st_mode&022)&&
  (want.st_mode&0111)&&!fstatat(proc,"self/ns/pid",&self,0)&&
  !fstatat(proc,"1/ns/pid",&init,0)&&same(&self,&init)&&
  scan(proc,expected,&want,end)&&scan(proc,expected,&want,end)&&
  !stat(expected,&again)&&same(&want,&again)&&before(end);
 if(file>=0)close(file);
 if(proc>=0)close(proc);
 return ok;
}
int nf_opennds_absence_observe(int64_t end){return absence(EXECUTABLE,end);}
int nf_uhttpd_absence_observe(int64_t end){
#ifdef NF_NDS_ABSENCE_FIXTURE
 return absence("/usr/bin/sleep",end);
#else
 return absence("/usr/sbin/uhttpd",end);
#endif
}
