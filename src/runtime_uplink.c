/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "runtime_uplink.h"
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
static int same(const struct stat *a,const struct stat *b){
 return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_mode==b->st_mode&&
  a->st_uid==b->st_uid&&a->st_nlink==b->st_nlink&&a->st_size==b->st_size&&
  a->st_mtim.tv_sec==b->st_mtim.tv_sec&&a->st_mtim.tv_nsec==b->st_mtim.tv_nsec&&
  a->st_ctim.tv_sec==b->st_ctim.tv_sec&&a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
const char *nf_runtime_uplink_device(nf_uplink mode){
 return mode==NF_WIRED_DHCP?"wan":mode==NF_WIRED_PPPOE?"pppoe-wan":NULL;
}
int nf_runtime_uplink_same(const nf_runtime_uplink *a,const nf_runtime_uplink *b){
 return a&&b&&a->profile.mode==b->profile.mode&&a->profile.guest==b->profile.guest&&
   same(&a->file,&b->file)&&a->dir.st_dev==b->dir.st_dev&&a->dir.st_ino==b->dir.st_ino&&
   a->dir.st_uid==b->dir.st_uid&&a->dir.st_mode==b->dir.st_mode;
}
int nf_runtime_uplink_read(int dir,nf_runtime_uplink *out,char *scratch){
 if(!out||!scratch)return 0;
 memset(out,0,sizeof *out);nf_runtime_uplink value={0};struct stat last,path;
 int fd=-1,ok=0;size_t n=0;
 if(fstat(dir,&value.dir)||!S_ISDIR(value.dir.st_mode)||value.dir.st_uid!=geteuid()||(value.dir.st_mode&022))goto done;
 fd=openat(dir,"network",O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
 if(fd<0||fstat(fd,&value.file)||!S_ISREG(value.file.st_mode)||
    value.file.st_uid!=geteuid()||value.file.st_nlink!=1||(value.file.st_mode&07777)!=0600||
    value.file.st_size<=0||value.file.st_size>65536)goto done;
 while(n<(size_t)value.file.st_size){
  ssize_t got=read(fd,scratch+n,(size_t)value.file.st_size-n);
  if(got<0&&errno==EINTR)continue;
  if(got<=0)goto done;
  n+=(size_t)got;
 }
 char extra;ssize_t got;
 do{got=read(fd,&extra,1);}while(got<0&&errno==EINTR);
 if(got!=0||fstat(fd,&last)||!same(&value.file,&last)||
    fstatat(dir,"network",&path,AT_SYMLINK_NOFOLLOW)||!same(&value.file,&path)||
    !nf_snapshot_profile_parse(scratch,n,&value.profile)||
    !nf_runtime_uplink_device(value.profile.mode))goto done;
 *out=value;ok=1;
 done:if(fd>=0)close(fd);
 volatile char *wipe=scratch;for(size_t i=0;i<65537;i++)wipe[i]=0;
 return ok;
}
