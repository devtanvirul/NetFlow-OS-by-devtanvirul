#define _GNU_SOURCE
#include "stage_security.h"
#include <assert.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/wait.h>
static void put(int d,const char *name){int f=openat(d,name,O_CREAT|O_EXCL|O_WRONLY,0600);assert(f>=0&&write(f,"fixture",7)==7&&!close(f));}
static int dir(int d,const char *name){assert(!mkdirat(d,name,0700));int f=openat(d,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);assert(f>=0);return f;}
int main(void){
 char a[65],b[65],g[65],h[65],frame[NF_STAGE_BOUND_HEADER];
 memset(a,'a',64);a[64]=0;memset(b,'b',64);b[64]=0;memset(g,'1',64);g[64]=0;memset(h,'2',64);h[64]=0;
 assert(nf_stage_header_write(frame,a,g)==sizeof frame);
 assert(nf_stage_header_match(frame,sizeof frame,a,g)==sizeof frame);
 assert(!nf_stage_header_match(frame,sizeof frame,b,g)&&!nf_stage_header_match(frame,sizeof frame,a,h));
 assert(!nf_stage_header_match(frame,sizeof frame,NULL,NULL)&&!nf_stage_header_match(frame,sizeof frame-1,a,g));
 assert(!nf_stage_header_write(frame,a,NULL)&&!nf_stage_header_write(frame,"../bad",g));
 assert(nf_stage_header_write(frame,NULL,NULL)==4&&nf_stage_header_match(frame,4,NULL,NULL)==4&&!nf_stage_header_match(frame,4,a,g));
 assert(nf_stage_header_write(frame,a,h)==sizeof frame&&!nf_stage_header_match(frame,sizeof frame,a,g));
 char path[]="/tmp/nf-stage-security-XXXXXX";assert(mkdtemp(path));int p=open(path,O_RDONLY|O_DIRECTORY);assert(p>=0);
 int outside=dir(p,"outside");put(outside,"network");assert(!nf_stage_work_reap(p));assert(!faccessat(outside,"network",F_OK,0));
 assert(!unlinkat(outside,"network",0)&&!close(outside)&&!unlinkat(p,"outside",AT_REMOVEDIR));
 int pipefd[2];assert(!pipe(pipefd));pid_t child=fork();assert(child>=0);
 if(!child){close(pipefd[0]);int w=dir(p,"work.Abc123"),d=dir(w,"delta");put(w,"network");put(w,".firewall.tmp");put(d,"dhcp");assert(write(pipefd[1],"x",1)==1);for(;;)pause();}
 close(pipefd[1]);char c;assert(read(pipefd[0],&c,1)==1&&!close(pipefd[0]));assert(!kill(child,SIGKILL));int status;assert(waitpid(child,&status,0)==child&&WIFSIGNALED(status));
 assert(nf_stage_work_reap(p)&&faccessat(p,"work.Abc123",F_OK,0)<0&&errno==ENOENT);
 int w=dir(p,"work.Def456");assert(!symlinkat("/dev/null",w,"network"));assert(!nf_stage_work_reap(p));assert(!unlinkat(w,"network",0));
 put(w,"network");assert(!linkat(w,"network",w,"firewall",0));assert(!nf_stage_work_reap(p));assert(!unlinkat(w,"firewall",0));
 int d=dir(w,"delta");put(d,"foreign");assert(!nf_stage_work_reap(p));assert(!unlinkat(d,"foreign",0)&&!close(d)&&!close(w));
 assert(nf_stage_work_reap(p)&&nf_stage_work_reap(p));assert(!close(p)&&!rmdir(path));
 puts("PASS: owner/generation binding, stale and legacy rejection, killed workspace cleanup, foreign name/link rejection");return 0;
}
