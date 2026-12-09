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
/* Only fixed internal filenames. Committed UCI files, not libuci delta
 * overlays. File and path identity checked across the bounded read. */
static int read_fixed(int dir,const char *name,int private,struct stat *file,struct stat *directory,char *scratch,size_t *len){
 struct stat last,path;
 int fd=-1,ok=0;size_t n=0;*len=0;
 if(fstat(dir,directory)||!S_ISDIR(directory->st_mode)||directory->st_uid!=geteuid()||(directory->st_mode&022))goto done;
 fd=openat(dir,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
 if(fd<0||fstat(fd,file)||!S_ISREG(file->st_mode)||
    file->st_uid!=geteuid()||file->st_nlink!=1||
    ((file->st_mode&07777)!=0600&&(private||(file->st_mode&07777)!=0644))||
    file->st_size<=0||file->st_size>65536)goto done;
 while(n<(size_t)file->st_size){
  ssize_t got=read(fd,scratch+n,(size_t)file->st_size-n);
  if(got<0&&errno==EINTR)continue;
  if(got<=0)goto done;
  n+=(size_t)got;
 }
 char extra;ssize_t got;
 do{got=read(fd,&extra,1);}while(got<0&&errno==EINTR);
 if(got!=0||fstat(fd,&last)||!same(file,&last)||
    fstatat(dir,name,&path,AT_SYMLINK_NOFOLLOW)||!same(file,&path))goto done;
 *len=n;ok=1;
 done:if(fd>=0)close(fd);return ok;
}
static void wipe_buffer(char *scratch){
 volatile char *wipe=scratch;for(size_t i=0;i<65537;i++)wipe[i]=0;
}
int nf_runtime_uplink_read(int dir,nf_runtime_uplink *out,char *scratch){
 if(!out||!scratch)return 0;
 memset(out,0,sizeof *out);nf_runtime_uplink value={0};size_t n=0;
 int ok=read_fixed(dir,"network",1,&value.file,&value.dir,scratch,&n)&&
    nf_snapshot_profile_parse(scratch,n,&value.profile)&&nf_runtime_uplink_device(value.profile.mode);
 if(ok)*out=value;
 wipe_buffer(scratch);return ok;
}
int nf_runtime_offload_read(int dir,char *scratch){
 if(!scratch)return 0;
 struct stat file,folder;size_t n=0;
 int ok=read_fixed(dir,"firewall",0,&file,&folder,scratch,&n)&&nf_committed_offload_parse(scratch,n);
 wipe_buffer(scratch);return ok;
}
