#define _GNU_SOURCE
#include "stage_writer.h"
#include <assert.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/wait.h>
static void name(char out[130],char a,char b){memset(out,a,64);out[64]='.';memset(out+65,b,64);out[129]=0;}
static int prep(int p,const char *n){assert(!mkdirat(p,n,0700));int d=openat(p,n,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);assert(d>=0);int f=openat(d,"network",O_CREAT|O_EXCL|O_WRONLY,0600);assert(f>=0&&!close(f));return d;}
int main(void){
 char path[]="/tmp/nf-writers-XXXXXX",a[130],b[130],c[130];name(a,'a','1');name(b,'b','2');name(c,'c','3');assert(mkdtemp(path));int p=open(path,O_RDONLY|O_DIRECTORY);assert(p>=0&&!flock(p,LOCK_EX));
 int d=prep(p,a);assert(!flock(d,LOCK_EX));int k=prep(p,b);assert(!close(k));int o=prep(p,c);assert(!close(o));
 assert(nf_stage_writer_reap(p,b));assert(!faccessat(p,a,F_OK,0)&&!faccessat(p,b,F_OK,0));assert(faccessat(p,c,F_OK,0)<0&&errno==ENOENT);
 assert(!close(d));assert(nf_stage_writer_reap(p,b));assert(faccessat(p,a,F_OK,0)<0&&errno==ENOENT);
 k=openat(p,b,O_RDONLY|O_DIRECTORY);assert(k>=0&&!flock(k,LOCK_EX));assert(nf_stage_writer_remove(p,b,k)&&!close(k));assert(!flock(p,LOCK_UN));
 int pipefd[2];assert(!pipe(pipefd));pid_t pid=fork();assert(pid>=0);if(!pid){close(pipefd[0]);int q=open(path,O_RDONLY|O_DIRECTORY);assert(q>=0&&!flock(q,LOCK_EX));int w=prep(q,a);assert(!flock(w,LOCK_EX)&&write(pipefd[1],"x",1)==1);for(;;)pause();}
 close(pipefd[1]);char x;assert(read(pipefd[0],&x,1)==1&&!close(pipefd[0]));assert(flock(p,LOCK_EX|LOCK_NB)<0&&errno==EWOULDBLOCK);assert(!kill(pid,SIGKILL));int status;assert(waitpid(pid,&status,0)==pid&&WIFSIGNALED(status));assert(!flock(p,LOCK_EX|LOCK_NB)&&nf_stage_writer_reap(p,NULL));
 assert(!symlinkat("/dev/null",p,a));assert(!nf_stage_writer_reap(p,NULL));assert(!unlinkat(p,a,0));assert(nf_stage_writer_reap(p,NULL));assert(!close(p)&&!rmdir(path));
 puts("PASS: selected and locked writers preserved, killed writer reaped, symlink refused");return 0;
}
