/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#ifndef NF_TOPOLOGY_EXEC_REVIEW
#error "Review-only adapter: do not link into packaged services"
#endif
#include "topology_service_exec.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
typedef struct { const char *path,*verb; } command;
static int64_t monotonic_ms(void){
 struct timespec t;
 if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
 return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int before(int64_t end){
 int64_t t=monotonic_ms();
 return t>=0&&t<end;
}
/* Direct fixed argv, no shell expansion, ambient env, inherited journal FD
 * or diagnostic output. Only the invocation process group is bounded;
 * daemons started independently by procd still need native verification. */
static int execute(command cmd,int64_t end){
 if(!before(end))return 0;
 pid_t parent=getpid(),pid=fork();
 if(pid<0)return 0;
 if(!pid){
  if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent||setpgid(0,0))_exit(126);
  int fd=open("/dev/null",O_RDWR);
  if(fd<0||dup2(fd,0)<0||dup2(fd,1)<0||dup2(fd,2)<0)_exit(126);
  if(syscall(SYS_close_range,3u,UINT_MAX,0u))_exit(126);
  char *const argv[]={(char*)cmd.path,(char*)cmd.verb,NULL};
  char *const env[]={"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL=C",NULL};
#ifdef NF_TOPOLOGY_EXEC_FIXTURE
  /* Test binary re-exec only. Never run host or router services in CI. */
  execve("/proc/self/exe",argv,env);
#else
  if(chdir("/"))_exit(126);
  execve(cmd.path,argv,env);
#endif
  _exit(127);
 }
 if(setpgid(pid,pid)&&errno!=EACCES&&errno!=ESRCH){
  kill(pid,SIGKILL);
  while(waitpid(pid,NULL,0)<0&&errno==EINTR){}
  return 0;
 }
 for(;;){
  int status;
  pid_t got=waitpid(pid,&status,WNOHANG);
  if(got==pid)return WIFEXITED(status)&&WEXITSTATUS(status)==0&&before(end);
  if(got<0&&errno!=EINTR){
   /* ECHILD means this process no longer owns the child. */
   if(errno==ECHILD)return 0;
   break;
  }
  if(!before(end))break;
  struct timespec pause={0,10000000};
  nanosleep(&pause,NULL);
 }
 kill(-pid,SIGKILL);
 kill(pid,SIGKILL);
 while(waitpid(pid,NULL,0)<0&&errno==EINTR){}
 return 0;
}
static int verified(nf_topology_service_context *c,nf_reload_step step,int64_t end){
 return before(end)&&c->verify(c->verify_ctx,step,end)==1&&before(end);
}
int nf_topology_service_step_until(void *opaque,nf_reload_step step,int64_t absolute_end){
 nf_topology_service_context *c=opaque;
 if(!c||!c->verify||!c->timeout_ms||c->timeout_ms>10000)return 0;
 int64_t start=monotonic_ms();
 if(start<0)return 0;
 int64_t end=start+c->timeout_ms;
 if(absolute_end<end)end=absolute_end;
 if(!before(end))return 0;
 command cmds[2];unsigned n=1;
 switch(step){
  case NF_RELOAD_CHECK_GUARD:case NF_RELOAD_CHECK_HEALTH:
   return verified(c,step,end);
  case NF_RELOAD_STOP_WEB:cmds[0]=(command){"/etc/init.d/netflow-web","stop"};break;
  case NF_RELOAD_STOP_OPENNDS:cmds[0]=(command){"/etc/init.d/opennds","stop"};break;
  case NF_RELOAD_NETWORK:
   cmds[0]=(command){"/etc/init.d/network","reload"};
   cmds[1]=(command){"/sbin/wifi","reload"};n=2;break;
  case NF_RELOAD_FIREWALL:cmds[0]=(command){"/etc/init.d/firewall","reload"};break;
  case NF_RELOAD_DHCP:
   cmds[0]=(command){"/etc/init.d/dnsmasq","restart"};
   cmds[1]=(command){"/etc/init.d/odhcpd","restart"};n=2;break;
  case NF_RELOAD_START_OPENNDS:cmds[0]=(command){"/etc/init.d/opennds","start"};break;
  case NF_RELOAD_START_WEB:cmds[0]=(command){"/etc/init.d/netflow-web","start"};break;
  default:return 0;
 }
 for(unsigned i=0;i<n;i++)
  if(!verified(c,NF_RELOAD_CHECK_GUARD,end)||!execute(cmds[i],end)||
     !verified(c,NF_RELOAD_CHECK_GUARD,end))return 0;
 return verified(c,step,end);
}
int nf_topology_service_step(void *opaque,nf_reload_step step){
 return nf_topology_service_step_until(opaque,step,INT64_MAX);
}
