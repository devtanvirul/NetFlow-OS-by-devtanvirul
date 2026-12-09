/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "nds_config_review.h"
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef NF_NDS_CONFIG_FIXTURE
#define STATE "state"
#define ACTIVE "active"
#else
#define STATE "/etc/netflow"
#define ACTIVE "/etc/config"
#endif
static const char pinned[]=
"# Inert fresh-install template. Never activate without all release gates.\n"
"# Generate a unique faskey on the target during approved first boot; no bundled secret.\n"
"config opennds 'setup'\n"
"    option enabled '0'\n"
"    option auto_run '0'\n"
"    option flow_offloading_enable '0'\n"
"    option gatewayinterface 'br-subscriber'\n"
"    option gatewayport '2050'\n"
"    option gatewayfqdn 'disabled'\n"
"    option maxclients '254'\n"
"    option allow_preemptive_authentication '0'\n"
"    option login_option_enabled '0'\n"
"    option fasremoteip '10.77.30.1'\n"
"    option fasport '8080'\n"
"    option faspath '/index.html'\n"
"    option fas_secure_enabled '1'\n"
"    option dhcp_default_url_enable '0'\n"
"    option sessiontimeout '60'\n"
"    option checkinterval '15'\n"
"    option fwhook_enabled '1'\n";
static int before(int64_t end){
 struct timespec t;
 return !clock_gettime(CLOCK_MONOTONIC,&t)&&(int64_t)t.tv_sec*1000+t.tv_nsec/1000000<end;
}
static void wipe(void *p,size_t n){
 volatile unsigned char *b=p;while(n--)*b++=0;
}
static int private_dir(int fd,int strict){
 struct stat st;
 return fd>=0&&!fstat(fd,&st)&&S_ISDIR(st.st_mode)&&st.st_uid==0&&
  (strict?(st.st_mode&07777)==0700:!(st.st_mode&0022));
}
static int same(const struct stat *a,const struct stat *b){
 return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_size==b->st_size&&
  a->st_mode==b->st_mode&&a->st_uid==b->st_uid&&a->st_nlink==b->st_nlink&&
  a->st_mtim.tv_sec==b->st_mtim.tv_sec&&a->st_mtim.tv_nsec==b->st_mtim.tv_nsec&&
  a->st_ctim.tv_sec==b->st_ctim.tv_sec&&a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
static int read_private(int dir,const char *name,char *buf,size_t cap,size_t *len,int64_t end){
 *len=0;
 int fd=openat(dir,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
 if(fd<0)return 0;
 struct stat a,b;int ok=0;
 if(!before(end)||fstat(fd,&a)||!S_ISREG(a.st_mode)||a.st_uid!=0||
    (a.st_mode&07777)!=0600||a.st_nlink!=1||a.st_size<=0||(uint64_t)a.st_size>=cap)goto done;
 size_t n=(size_t)a.st_size,used=0;
 while(used<n){
  if(!before(end))goto done;
  ssize_t got=read(fd,buf+used,n-used);
  if(got<=0)goto done;
  used+=(size_t)got;
 }
 char extra;
 if(read(fd,&extra,1)!=0||fstat(fd,&b)||!same(&a,&b)||
    fstatat(dir,name,&b,AT_SYMLINK_NOFOLLOW)||!same(&a,&b)||memchr(buf,0,n)||!before(end))goto done;
 buf[n]=0;*len=n;ok=1;
 done:close(fd);return ok;
}
static int enable(char *buf,const char *option){
 char *p=strstr(buf,option);
 if(!p||strstr(p+strlen(option),option))return 0;
 p[strlen(option)-3]='1';return 1;
}
int nf_nds_config_observe(int64_t end){
 if(!before(end))return 0;
 int state=-1,identity=-1,active=-1,ok=0;
 char key[66]={0},expected[4096]={0},staged[4096]={0},live[4096]={0};
 char again[66]={0};size_t kn=0,sn=0,ln=0,an=0;
 state=open(STATE,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 active=open(ACTIVE,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(!private_dir(state,1)||!private_dir(active,0))goto done;
 identity=openat(state,"identity",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(!private_dir(identity,1)||!read_private(identity,"fas.key",key,sizeof key,&kn,end)||
    kn!=65||key[64]!='\n'||strspn(key,"0123456789abcdef")!=64)goto done;
 int n=snprintf(expected,sizeof expected,"%s    option faskey '%.*s'\n",pinned,64,key);
 if(n<=0||(size_t)n>=sizeof expected||
    !read_private(state,"opennds.disabled",staged,sizeof staged,&sn,end)||
    sn!=(size_t)n||memcmp(expected,staged,sn))goto done;
 if(!enable(expected,"option enabled '0'\n")||!enable(expected,"option auto_run '0'\n")||
    !read_private(active,"opennds",live,sizeof live,&ln,end)||
    ln!=(size_t)n||memcmp(expected,live,ln))goto done;
 /* Repeat all file observations under the caller's external writer lock.
  * Only the two activation bytes can differ between staged and live. */
 if(!read_private(identity,"fas.key",again,sizeof again,&an,end)||an!=kn||memcmp(key,again,kn))goto done;
 if(!read_private(active,"opennds",live,sizeof live,&ln,end)||ln!=(size_t)n||memcmp(expected,live,ln))goto done;
 n=snprintf(expected,sizeof expected,"%s    option faskey '%.*s'\n",pinned,64,key);
 if(n<=0||(size_t)n>=sizeof expected||
    !read_private(state,"opennds.disabled",staged,sizeof staged,&sn,end)||sn!=(size_t)n||memcmp(expected,staged,sn))goto done;
 ok=before(end);
 done:
 if(identity>=0)close(identity);
 if(active>=0)close(active);
 if(state>=0)close(state);
 wipe(key,sizeof key);wipe(again,sizeof again);wipe(expected,sizeof expected);
 wipe(staged,sizeof staged);wipe(live,sizeof live);
 return ok;
}
