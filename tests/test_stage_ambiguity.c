#define _GNU_SOURCE
#include "config_journal.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>
static int inject,renamed,terminal_sync_blocked;
int __real_renameat(int,const char*,int,const char*);
int __wrap_renameat(int a,const char *b,int c,const char *d){int r=__real_renameat(a,b,c,d);if(!r&&inject==1&&!strcmp(d,"stage.generation"))renamed=1;if(!r&&inject==2&&(!strcmp(d,"live.confirmed")||!strcmp(d,"live.rolledback")))terminal_sync_blocked=1;return r;}
int __real_fsync(int);
int __wrap_fsync(int fd){if(terminal_sync_blocked||renamed){renamed=0;errno=EIO;return -1;}return __real_fsync(fd);}
static const char *names[]={"network","wireless","firewall","dhcp","opennds"};
static void fill(int d,const char *s){for(size_t i=0;i<NF_CONFIG_FILES;i++){int f=openat(d,names[i],O_CREAT|O_TRUNC|O_WRONLY,0600);assert(f>=0&&write(f,s,strlen(s))==(ssize_t)strlen(s)&&!close(f));}}
static int reload(void *ctx){(void)ctx;return 1;}
static void terminal_case(int confirmed){
 char jp[]="/tmp/nf-terminal-j-XXXXXX",lp[]="/tmp/nf-terminal-l-XXXXXX",cp[]="/tmp/nf-terminal-c-XXXXXX";
 assert(mkdtemp(jp)&&mkdtemp(lp)&&mkdtemp(cp));
 int j=open(jp,O_RDONLY|O_DIRECTORY),l=open(lp,O_RDONLY|O_DIRECTORY),c=open(cp,O_RDONLY|O_DIRECTORY);
 assert(j>=0&&l>=0&&c>=0&&!flock(j,LOCK_EX));
 char id[65],owner[65],actual[65];memset(id,'1',64);id[64]=0;memset(owner,'a',64);owner[64]=0;
 fill(l,"old");fill(c,"new");assert(nf_live_begin_owned(j,l,c,100,id,owner,reload,NULL));
 const char *receipt=confirmed?"live.confirmed":"live.rolledback";int outcome=confirmed?1:2;
 inject=2;
 if(confirmed)assert(!nf_live_confirm_owned(j,l,50,1,id,owner,reload,NULL));
 else assert(!nf_live_recover(j,l,reload,NULL));
 inject=0;
 assert(terminal_sync_blocked&&!faccessat(j,receipt,F_OK,0));
 assert(nf_live_receipt(j,actual)==-1);
 assert(!nf_live_receipt_ack(j,id,outcome)&&!faccessat(j,receipt,F_OK,0));
 assert(!nf_live_begin_owned(j,l,c,100,id,owner,reload,NULL));
 assert(!close(j));j=open(jp,O_RDONLY|O_DIRECTORY);assert(j>=0&&!flock(j,LOCK_EX));
 assert(nf_live_receipt(j,actual)==-1);
 terminal_sync_blocked=0;
 assert(nf_live_receipt(j,actual)==outcome&&!strcmp(actual,id));
 assert(nf_live_receipt_ack(j,id,outcome)&&nf_live_receipt(j,actual)==0);
 for(size_t i=0;i<NF_CONFIG_FILES;i++){
  char b[8],name[32];int f=openat(l,names[i],O_RDONLY);
  assert(f>=0&&read(f,b,sizeof b)==3&&!memcmp(b,confirmed?"new":"old",3)&&!close(f));
  snprintf(name,sizeof name,"prior.%s",names[i]);assert(!unlinkat(j,name,0));
  snprintf(name,sizeof name,"next.%s",names[i]);assert(!unlinkat(j,name,0));
  assert(!unlinkat(l,names[i],0)&&!unlinkat(c,names[i],0));
 }
 assert(!close(j)&&!close(l)&&!close(c)&&!rmdir(jp)&&!rmdir(lp)&&!rmdir(cp));
}
int main(void){
 terminal_case(1);terminal_case(0);
 puts("PASS: terminal receipt sync failure blocks audit and acknowledgement until durable retry");
 char jp[]="/tmp/nf-amb-j-XXXXXX",sp[]="/tmp/nf-amb-s-XXXXXX",dp[]="/tmp/nf-amb-d-XXXXXX";
 assert(mkdtemp(jp)&&mkdtemp(sp)&&mkdtemp(dp));int j=open(jp,O_RDONLY|O_DIRECTORY),s=open(sp,O_RDONLY|O_DIRECTORY),d=open(dp,O_RDONLY|O_DIRECTORY);assert(j>=0&&s>=0&&d>=0&&!flock(j,LOCK_EX));
 char a[65],g[65],h[65],k[65];memset(a,'a',64);a[64]=0;memset(g,'1',64);g[64]=0;memset(h,'2',64);h[64]=0;memset(k,'3',64);k[64]=0;
 fill(s,"old");assert(nf_stage_generation_publish_bound(j,s,a,g));
 fill(s,"new");inject=1;assert(!nf_stage_generation_publish_bound(j,s,a,h));inject=0;
 assert(!faccessat(j,"stage.unready",F_OK,0));assert(!nf_stage_generation_snapshot_bound(j,d,a,g)&&!nf_stage_generation_snapshot_bound(j,d,a,h));
 close(j);j=open(jp,O_RDONLY|O_DIRECTORY);assert(j>=0&&!flock(j,LOCK_EX));assert(!nf_stage_generation_snapshot_bound(j,d,a,h));
 assert(nf_stage_generation_publish_bound(j,s,a,k));assert(faccessat(j,"stage.unready",F_OK,0)<0&&errno==ENOENT);
 assert(!nf_stage_generation_snapshot_bound(j,d,a,h)&&nf_stage_generation_snapshot_bound(j,d,a,k));
 for(size_t i=0;i<NF_CONFIG_FILES;i++){char b[8];int f=openat(d,names[i],O_RDONLY);assert(f>=0&&read(f,b,sizeof b)==3&&!memcmp(b,"new",3)&&!close(f));assert(!unlinkat(d,names[i],0)&&!unlinkat(s,names[i],0));}
 assert(!unlinkat(j,"stage.generation",0)&&!close(j)&&!close(s)&&!close(d)&&!rmdir(jp)&&!rmdir(sp)&&!rmdir(dp));
 puts("PASS: ambiguous post-rename fsync blocks both IDs across reopen; fresh publication recovers");return 0;
}
