/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "runtime_tx_gate.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <sys/wait.h>
static void file(int d,const char *n){
 int f=openat(d,n,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
 assert(f>=0&&!close(f));
}
int main(void){
 umask(077);
 char tmp[]="/tmp/nf-runtime-gate-XXXXXX";
 assert(mkdtemp(tmp));
 int state=open(tmp,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
 assert(state>=0);int held=99;
 assert(nf_runtime_tx_enter(state,&held)==1&&held==-1);
 file(state,"tx-recovery-enabled");
 assert(nf_runtime_tx_enter(state,&held)==-1&&held==-1);
 assert(!mkdirat(state,"uci-journal",0700));
 int j=openat(state,"uci-journal",O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
 assert(j>=0);
 assert(nf_runtime_tx_enter(state,&held)==0&&held==-1);
 assert(!flock(j,LOCK_EX|LOCK_NB));
 int readiness=nf_runtime_ready_publish(j);assert(readiness>=0);
 assert(!flock(j,LOCK_UN));
 assert(nf_runtime_tx_enter(state,&held)==1&&held>=0);
 assert(flock(j,LOCK_EX|LOCK_NB)&&errno==EWOULDBLOCK);
 nf_runtime_tx_leave(&held);assert(held==-1);
 assert(!flock(j,LOCK_EX|LOCK_NB));
 assert(nf_runtime_tx_enter(state,&held)==0&&held==-1);
 assert(!flock(j,LOCK_UN));
 const char *const markers[]={"live.pending","live.confirmed","live.rolledback","live.release"};
 for(unsigned i=0;i<4;i++){
  file(j,markers[i]);
  assert(nf_runtime_tx_enter(state,&held)==0&&held==-1);
  assert(!unlinkat(j,markers[i],0));
 }
 assert(!symlinkat("absent",j,"live.pending"));
 assert(nf_runtime_tx_enter(state,&held)==0&&held==-1);
 assert(!unlinkat(j,"live.pending",0));
 assert(!fchmod(j,0755));
 assert(nf_runtime_tx_enter(state,&held)==-1&&held==-1);
 assert(!fchmod(j,0700));
 assert(nf_runtime_tx_enter(state,&held)==1&&held>=0);
 nf_runtime_tx_leave(&held);
 /* A persistent ready file is not evidence after the owner exits. */
 close(readiness);
 assert(nf_runtime_tx_enter(state,&held)==0&&held==-1);
 assert(!unlinkat(j,"watch.ready",0));
 assert(!symlinkat("absent",j,"watch.ready"));
 assert(nf_runtime_tx_enter(state,&held)==-1&&held==-1);
 assert(!unlinkat(j,"watch.ready",0));
 /* Exercise actual owner process death: no stale readiness. */
 int pipefd[2];assert(!pipe(pipefd));
 pid_t child=fork();assert(child>=0);
 if(!child){
  close(pipefd[0]);int ready=nf_runtime_ready_publish(j);
  if(ready<0||write(pipefd[1],"x",1)!=1)_exit(1);
  for(;;)pause();
 }
 close(pipefd[1]);char msg;
 assert(read(pipefd[0],&msg,1)==1);close(pipefd[0]);
 assert(nf_runtime_tx_enter(state,&held)==1&&held>=0);nf_runtime_tx_leave(&held);
 assert(!kill(child,SIGKILL));int status;assert(waitpid(child,&status,0)==child&&WIFSIGNALED(status));
 assert(nf_runtime_tx_enter(state,&held)==0&&held==-1);
 assert(!unlinkat(j,"watch.ready",0));
 close(j);assert(!unlinkat(state,"uci-journal",AT_REMOVEDIR));
 assert(!symlinkat("absent",state,"uci-journal"));
 assert(nf_runtime_tx_enter(state,&held)==-1&&held==-1);
 assert(!unlinkat(state,"uci-journal",0)&&!unlinkat(state,"tx-recovery-enabled",0));
 close(state);assert(!rmdir(tmp));
 puts("PASS: journal lease, pending/receipt pause, readiness owner death and unsafe readiness paths fail closed");
 return 0;
}
