#ifndef NF_STAGE_SECURITY_H
#define NF_STAGE_SECURITY_H
/* Lab staging helpers: caller holds the shared journal flock. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#define NF_STAGE_BOUND_HEADER 132u
static inline int nf_stage_hex(const char *s){
 return s&&strlen(s)==64&&strspn(s,"0123456789abcdef")==64;
}
static inline size_t nf_stage_header_write(char *b,const char *owner,const char *generation){
 if(!owner&&!generation){memcpy(b,"NFG1",4);return 4;}
 if(!nf_stage_hex(owner)||!nf_stage_hex(generation))return 0;
 memcpy(b,"NFG2",4);memcpy(b+4,owner,64);memcpy(b+68,generation,64);return NF_STAGE_BOUND_HEADER;
}
static inline size_t nf_stage_header_match(const char *b,size_t n,const char *owner,const char *generation){
 char expected[NF_STAGE_BOUND_HEADER];size_t len=nf_stage_header_write(expected,owner,generation);
 return len&&n>=len&&!memcmp(b,expected,len)?len:0;
}
static inline int nf_stage_work_private(int fd){
 struct stat st;return !fstat(fd,&st)&&S_ISDIR(st.st_mode)&&st.st_uid==geteuid()&&(st.st_mode&07777)==0700;
}
static inline int nf_stage_work_name(const char *s){
 return s&&strlen(s)==11&&!strncmp(s,"work.",5)&&strspn(s+5,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")==6;
}
/* Never follow a link, recurse into arbitrary directories or delete an
 * unknown name. An unexpected object blocks reuse, not transaction recovery. */
static inline int nf_stage_work_file(int d,const char *name){
 struct stat st;
 if(fstatat(d,name,&st,AT_SYMLINK_NOFOLLOW))return errno==ENOENT;
 return S_ISREG(st.st_mode)&&st.st_uid==geteuid()&&st.st_nlink==1&&
        !(st.st_mode&077)&&!unlinkat(d,name,0);
}
static inline int nf_stage_work_files(int d){
 static const char *const names[]={"network","wireless","firewall","dhcp","opennds"};
 for(size_t i=0;i<sizeof names/sizeof names[0];i++){
  char tmp[32];int n=snprintf(tmp,sizeof tmp,".%s.tmp",names[i]);
  if(n<0||(size_t)n>=sizeof tmp||!nf_stage_work_file(d,names[i])||!nf_stage_work_file(d,tmp))return 0;
 }
 return 1;
}
static inline int nf_stage_work_remove(int parent,const char *name){
 if(!nf_stage_work_private(parent)||!nf_stage_work_name(name))return 0;
 int d=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(d<0)return errno==ENOENT;
 int ok=nf_stage_work_private(d);
 if(ok){
  int delta=openat(d,"delta",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  if(delta<0)ok=errno==ENOENT;
  else{ok=nf_stage_work_private(delta)&&nf_stage_work_files(delta);close(delta);if(ok)ok=!unlinkat(d,"delta",AT_REMOVEDIR);}
 }
 if(ok)ok=nf_stage_work_files(d);
 close(d);return ok&&!unlinkat(parent,name,AT_REMOVEDIR);
}
static inline int nf_stage_work_reap(int parent){
 if(!nf_stage_work_private(parent))return 0;
 int fd=openat(parent,".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0)return 0;
 DIR *dir=fdopendir(fd);if(!dir){close(fd);return 0;}
 /* Gather before deleting, bound the number of workspaces and reject
  * foreign names. A crash cannot create an unbounded cleanup traversal. */
 char names[16][12];size_t count=0;int ok=1;struct dirent *e;
 for(;;){errno=0;e=readdir(dir);if(!e){if(errno)ok=0;break;}
  if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
  if(count==16||!nf_stage_work_name(e->d_name)){ok=0;break;}
  memcpy(names[count++],e->d_name,12);
 }
 if(closedir(dir))ok=0;
 for(size_t i=0;ok&&i<count;i++)ok=nf_stage_work_remove(parent,names[i]);
 return ok;
}
#endif
