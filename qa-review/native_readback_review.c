/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#ifndef NF_NATIVE_READBACK_REVIEW
#error "Review-only; do not link into installed services"
#endif
#include "native_readback_review.h"
#include "fw4_policy_review.h"
#include "netifd_wan_review.h"
#include "uplink_observation.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define NF_CAPTURE_MAX 262144u
typedef enum { READ_NFT,READ_DNS,READ_NDS,READ_CONTROL,READ_WAN } read_op;
static int64_t ms(void){
 struct timespec t;
 if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
 return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int before(int64_t end){
 int64_t t=ms();return t>=0&&t<end;
}
static int capture(read_op op,char *out,size_t cap,size_t *len,int64_t end){
 *len=0;
 if(!out||cap<2||cap>NF_CAPTURE_MAX+1)return 0;
 memset(out,0,cap);
 int64_t start=ms();if(start<0||end<=start)return 0;
 if(end-start>2000)end=start+2000;
 for(int i=0;i<3;i++)if(fcntl(i,F_GETFD)<0)return 0;
 int fd=(int)syscall(SYS_memfd_create,"nf-readback",1u);
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);
 if(fd<0||null<0){if(fd>=0)close(fd);if(null>=0)close(null);return 0;}
 char *const nft[]={"/usr/sbin/nft","-j","list","ruleset",NULL};
 char *const dns[]={"/bin/ubus","call","service","list","{\"name\":\"dnsmasq\"}",NULL};
 char *const nds[]={"/bin/ubus","call","service","list","{\"name\":\"opennds\"}",NULL};
 char *const ctl[]={"/usr/libexec/netflow-candidate/reconcile-nds","--nds-ready",NULL};
 char *const wan[]={"/bin/ubus","call","network.interface.wan","status",NULL};
 char *const *argv=op==READ_NFT?nft:op==READ_DNS?dns:op==READ_NDS?nds:op==READ_WAN?wan:ctl;
 char *const env[]={"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL=C",NULL};
 pid_t parent=getpid(),pid=fork();
 if(!pid){
  struct rlimit limit={cap-1,cap-1};
  if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent||setpgid(0,0)||
     chdir("/")||setrlimit(RLIMIT_FSIZE,&limit)||dup2(null,0)<0||
     dup2(fd,1)<0||dup2(null,2)<0||syscall(SYS_close_range,3u,UINT_MAX,0u))_exit(126);
#ifdef NF_NATIVE_READBACK_FIXTURE
  execve("/proc/self/exe",argv,env);
#else
  execve(argv[0],argv,env);
#endif
  _exit(127);
 }
 close(null);
 int ok=0,status=0,owned=pid>0;
 if(pid>0){
  if(setpgid(pid,pid)&&errno!=EACCES&&errno!=ESRCH)goto cleanup;
  while(before(end)){
   pid_t got=waitpid(pid,&status,WNOHANG);
   if(got==pid){owned=0;ok=WIFEXITED(status)&&WEXITSTATUS(status)==0;break;}
   if(got<0&&errno!=EINTR){if(errno==ECHILD)owned=0;break;}
   struct timespec pause={0,10000000};nanosleep(&pause,NULL);
  }
 }
 cleanup:
 if(owned){
  kill(-pid,SIGKILL);kill(pid,SIGKILL);
  while(waitpid(pid,NULL,0)<0&&errno==EINTR){}
 }
 struct stat st;
 if(ok&&before(end)&&!fstat(fd,&st)&&st.st_size>=0&&(uint64_t)st.st_size<cap){
  size_t n=(size_t)st.st_size;
  if(pread(fd,out,n,0)==(ssize_t)n&&!memchr(out,0,n)&&before(end))*len=n;
  else ok=0;
 }else ok=0;
 close(fd);
 if(!ok)memset(out,0,cap);
 return ok;
}
int nf_native_guard_observe(nf_nft_guard_inventory *out,int64_t end_ms){
 if(!out)return 0;
 out->nds_present=0;
 char *buf=malloc(NF_CAPTURE_MAX+1);
 if(!buf)return 0;
 size_t n;
 int ok=capture(READ_NFT,buf,NF_CAPTURE_MAX+1,&n,end_ms)&&
        nf_nft_guard_parse(buf,n,out)&&before(end_ms);
 if(!ok)out->nds_present=0;
 free(buf);return ok;
}
/* Guard and policy must be in the same captured snapshot. */
int nf_native_fw4_postreload_observe(int64_t end_ms){
 char *buf=malloc(NF_CAPTURE_MAX+1);
 if(!buf)return 0;
 size_t n;nf_nft_guard_inventory inventory;
 int ok=capture(READ_NFT,buf,NF_CAPTURE_MAX+1,&n,end_ms)&&
        nf_nft_guard_parse(buf,n,&inventory)&&nf_fw4_policy_parse(buf,n)&&before(end_ms);
 free(buf);return ok;
}
nf_service_inventory_state nf_native_service_pid(nf_service_name service,pid_t *pid,int64_t end_ms){
 if(!pid)return NF_SERVICE_UNKNOWN;
 *pid=0;
 if(service!=NF_SERVICE_DNSMASQ&&service!=NF_SERVICE_OPENNDS)return NF_SERVICE_UNKNOWN;
 char *buf=malloc(65537);
 if(!buf)return NF_SERVICE_UNKNOWN;
 size_t n;
 nf_service_inventory_state result=NF_SERVICE_UNKNOWN;
 if(capture(service==NF_SERVICE_DNSMASQ?READ_DNS:READ_NDS,buf,65537,&n,end_ms))
  result=nf_service_inventory_parse(service,buf,n,pid);
 if(!before(end_ms)){*pid=0;result=NF_SERVICE_UNKNOWN;}
 free(buf);return result;
}
int nf_native_nds_control_ready(int64_t end_ms){
 char buf[2];size_t n;
 return capture(READ_CONTROL,buf,sizeof buf,&n,end_ms)&&n==0&&before(end_ms);
}
int nf_native_wired_status(int guest,int64_t end_ms){
 if(guest!=0&&guest!=1)return 0;
 char *buf=malloc(65537);
 if(!buf)return 0;
 size_t n;nf_netifd_wan a,b;
 int ok=capture(READ_WAN,buf,65537,&n,end_ms)&&nf_netifd_wan_parse(buf,n,guest,&a)&&
        nf_observe_wired_dhcp_match(guest,a.local,a.prefix,a.gateway,end_ms)==1&&
        capture(READ_WAN,buf,65537,&n,end_ms)&&nf_netifd_wan_parse(buf,n,guest,&b)&&
        !strcmp(a.local,b.local)&&!strcmp(a.gateway,b.gateway)&&!strcmp(a.server,b.server)&&
        a.prefix==b.prefix&&a.lease==b.lease&&before(end_ms);
 free(buf);return ok;
}
