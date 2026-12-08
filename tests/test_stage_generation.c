#define _GNU_SOURCE
#include "config_journal.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
static const char *names[]={"network","wireless","firewall","dhcp","opennds"};
static int source,dest,mode,changed,signal_fd=-1;
static void put(int d,const char *name,const char *s){int f=openat(d,name,O_WRONLY|O_CREAT|O_TRUNC,0600);assert(f>=0&&write(f,s,strlen(s))==(ssize_t)strlen(s)&&!close(f));}
static void fill(int d,const char *s){for(size_t i=0;i<NF_CONFIG_FILES;i++)put(d,names[i],s);}
static void clear(int d){for(size_t i=0;i<NF_CONFIG_FILES;i++)assert(!unlinkat(d,names[i],0));}
static void check(int d,const char *s){for(size_t i=0;i<NF_CONFIG_FILES;i++){char b[32];int f=openat(d,names[i],O_RDONLY);assert(f>=0&&read(f,b,sizeof b)==(ssize_t)strlen(s)&&!memcmp(b,s,strlen(s))&&!close(f));}}
int __real_renameat(int,const char*,int,const char*);
int __wrap_renameat(int a,const char *b,int c,const char *d){
 if(mode==1&&!strcmp(d,"stage.generation")){
  assert(write(signal_fd,"x",1)==1);for(;;)pause();
 }
 int rc=__real_renameat(a,b,c,d);
 if(!rc&&mode==2&&!strcmp(d,"stage.generation"))_exit(77);
 if(!rc&&mode==3&&c==dest&&!changed&&!strcmp(d,"network")){changed=1;fill(source,"generation-B");}
 return rc;
}
ssize_t __real_read(int,void*,size_t);
ssize_t __wrap_read(int fd,void *b,size_t n){
 ssize_t rc=__real_read(fd,b,n);
 if(mode==4&&!changed&&rc>0){changed=1;put(source,"wireless","generation-B");}
 return rc;
}
static void snapshot(int j,const char *s){assert(nf_stage_generation_snapshot(j,dest));check(dest,s);clear(dest);}
int main(void){
 char jp[]="/tmp/nf-stage-j-XXXXXX",sp[]="/tmp/nf-stage-s-XXXXXX",dp[]="/tmp/nf-stage-d-XXXXXX";
 assert(mkdtemp(jp)&&mkdtemp(sp)&&mkdtemp(dp));
 int j=open(jp,O_RDONLY|O_DIRECTORY|O_CLOEXEC);source=open(sp,O_RDONLY|O_DIRECTORY);dest=open(dp,O_RDONLY|O_DIRECTORY);assert(j>=0&&source>=0&&dest>=0);
 assert(!flock(j,LOCK_EX));assert(!nf_stage_generation_snapshot(j,dest));
 fill(source,"generation-A");assert(nf_stage_generation_publish(j,source));snapshot(j,"generation-A");
 mode=4;changed=0;assert(!nf_stage_generation_publish(j,source)&&changed);mode=0;snapshot(j,"generation-A");
 fill(source,"generation-A");mode=3;changed=0;assert(!nf_stage_snapshot(source,dest)&&changed);mode=0;clear(dest);
 snapshot(j,"generation-A");assert(!flock(j,LOCK_UN));
 /* Kill a real publisher before atomic rename, with the shared lock held. */
 int pipefd[2];assert(!pipe(pipefd));pid_t p=fork();assert(p>=0);
 if(!p){close(pipefd[0]);close(j);int child=open(jp,O_RDONLY|O_DIRECTORY);assert(child>=0&&!flock(child,LOCK_EX));mode=1;signal_fd=pipefd[1];(void)nf_stage_generation_publish(child,source);_exit(99);}
 close(pipefd[1]);char ch;assert(read(pipefd[0],&ch,1)==1);close(pipefd[0]);
 assert(flock(j,LOCK_EX|LOCK_NB)==-1&&(errno==EWOULDBLOCK||errno==EAGAIN));
 assert(!kill(p,9));int status;assert(waitpid(p,&status,0)==p&&WIFSIGNALED(status));
 assert(!flock(j,LOCK_EX|LOCK_NB));assert(!faccessat(j,".stage.generation.tmp",F_OK,0));snapshot(j,"generation-A");assert(faccessat(j,".stage.generation.tmp",F_OK,0)<0&&errno==ENOENT);assert(!flock(j,LOCK_UN));
 /* Process exit after rename: the complete replacement is visible, never a mixture.
  * This is not a power-loss/fsync qualification. */
 p=fork();assert(p>=0);if(!p){close(j);int child=open(jp,O_RDONLY|O_DIRECTORY);assert(child>=0&&!flock(child,LOCK_EX));mode=2;(void)nf_stage_generation_publish(child,source);_exit(99);}
 assert(waitpid(p,&status,0)==p&&WIFEXITED(status)&&WEXITSTATUS(status)==77);
 assert(!flock(j,LOCK_EX));snapshot(j,"generation-B");
 /* Invalid input preserves committed generation; malformed committed frame cannot materialize. */
 assert(!unlinkat(source,"firewall",0)&&!symlinkat("/dev/null",source,"firewall"));assert(!nf_stage_generation_publish(j,source));snapshot(j,"generation-B");
 put(j,"stage.generation","NFG1bad");assert(!nf_stage_generation_snapshot(j,dest));
 for(size_t i=0;i<NF_CONFIG_FILES;i++)assert(faccessat(dest,names[i],F_OK,0)<0&&errno==ENOENT);
 assert(!unlinkat(j,"stage.generation",0));clear(source);assert(!close(j)&&!close(source)&&!close(dest)&&!rmdir(jp)&&!rmdir(sp)&&!rmdir(dp));
 puts("PASS: coherent generation, mutation rejection, shared lock exclusion, pre/post-rename process crash and malformed frame");return 0;
}
