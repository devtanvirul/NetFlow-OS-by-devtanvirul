#define _GNU_SOURCE
#include "stage_writer.h"
#include <assert.h>
#include <stdlib.h>
#include <sys/wait.h>
static void name(char n[130]){memset(n,'a',64);n[64]='.';memset(n+65,'1',64);n[129]=0;}
int main(int argc,char **argv){
 char n[130];name(n);
 if(argc==2){
  int actual=open(argv[1],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);assert(actual>=0);
  int p=nf_stage_writer_adopt(actual,9);assert(p>=10);
  assert(nf_stage_writer_reap(p,n));int d=openat(p,n,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);assert(d>=0&&!flock(d,LOCK_EX|LOCK_NB));
  assert(nf_stage_writer_remove(p,n,d));assert(!close(d)&&!close(p)&&!close(actual));return 0;
 }
 char path[]="/tmp/nf-handoff-XXXXXX",other[]="/tmp/nf-handoff-other-XXXXXX";assert(mkdtemp(path)&&mkdtemp(other));
 int p=open(path,O_RDONLY|O_DIRECTORY),q=open(path,O_RDONLY|O_DIRECTORY),r=open(other,O_RDONLY|O_DIRECTORY);assert(p>=0&&q>=0&&r>=0&&!flock(p,LOCK_EX));
 assert(nf_stage_writer_adopt(q,r)<0&&nf_stage_writer_adopt(q,q)<0&&nf_stage_writer_adopt(q,-1)<0);
 assert(nf_stage_writer_adopt(p,q)<0);assert(!mkdirat(p,n,0700));
 pid_t child=fork();assert(child>=0);
 if(!child){assert(dup2(p,9)==9);assert(fcntl(9,F_SETFD,0)==0);execl(argv[0],argv[0],path,(char*)NULL);_exit(127);}
 int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
 assert(faccessat(p,n,F_OK,0)<0&&errno==ENOENT);assert(flock(q,LOCK_EX|LOCK_NB)<0&&errno==EWOULDBLOCK);
 assert(!close(p)&&!flock(q,LOCK_EX|LOCK_NB)&&!close(q)&&!close(r)&&!rmdir(path)&&!rmdir(other));
 puts("PASS: inherited writer flock across exec, inode mismatch and competing descriptor rejection");return 0;
}
