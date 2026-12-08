#ifndef NF_STAGE_WRITER_H
#define NF_STAGE_WRITER_H
#include "stage_security.h"
#include <sys/file.h>
/* Root-private namespace. Every cooperative producer holds parent flock
 * while creating/filling a directory. Stage and reaper hold parent flock
 * and acquire the individual directory lock without waiting. */
static inline int nf_stage_writer_name(const char *s){
 return s&&strlen(s)==129&&s[64]=='.'&&strspn(s,"0123456789abcdef")==64&&nf_stage_hex(s+65);
}
static inline int nf_stage_writer_remove(int parent,const char *name,int d){
 struct stat a,b;
 return nf_stage_work_private(parent)&&nf_stage_writer_name(name)&&nf_stage_work_private(d)&&
        !fstat(d,&a)&&!fstatat(parent,name,&b,AT_SYMLINK_NOFOLLOW)&&a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&
        nf_stage_work_files(d)&&!unlinkat(parent,name,AT_REMOVEDIR);
}
/* Adopt the producer's inherited open file description across exec.
 * Compare against the trusted path descriptor; never unlock the shared
 * description here. A distinct description cannot acquire a busy lock. */
static inline int nf_stage_writer_adopt(int actual,int inherited){
 struct stat a,b;
 if(actual==inherited||!nf_stage_work_private(actual)||!nf_stage_work_private(inherited)||
    fstat(actual,&a)||fstat(inherited,&b)||a.st_dev!=b.st_dev||a.st_ino!=b.st_ino||
    flock(inherited,LOCK_EX|LOCK_NB))return -1;
 return fcntl(inherited,F_DUPFD_CLOEXEC,10);
}
/* Caller owns parent lock. Preserve the selected preparation and busy
 * directories; reject unexpected objects, limit enumeration to 16 entries. */
static inline int nf_stage_writer_reap(int parent,const char *keep){
 if(!nf_stage_work_private(parent)||(keep&&!nf_stage_writer_name(keep)))return 0;
 int fd=openat(parent,".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0)return 0;
 DIR *dir=fdopendir(fd);if(!dir){close(fd);return 0;}
 char names[16][130];size_t count=0;int ok=1;struct dirent *e;
 for(;;){errno=0;e=readdir(dir);if(!e){if(errno)ok=0;break;}
  if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
  if(count==16||!nf_stage_writer_name(e->d_name)){ok=0;break;}
  memcpy(names[count++],e->d_name,130);
 }
 if(closedir(dir))ok=0;
 for(size_t i=0;ok&&i<count;i++){
  if(keep&&!strcmp(keep,names[i]))continue;
  int d=openat(parent,names[i],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  if(d<0){ok=errno==ENOENT;continue;}
  if(!nf_stage_work_private(d))ok=0;
  else if(flock(d,LOCK_EX|LOCK_NB))ok=errno==EWOULDBLOCK||errno==EAGAIN;
  else ok=nf_stage_writer_remove(parent,names[i],d);
  close(d);
 }
 return ok;
}
#endif
