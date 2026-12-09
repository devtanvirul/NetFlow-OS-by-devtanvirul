/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#if !defined(NF_NATIVE_READBACK_REVIEW) && !defined(NF_NATIVE_READBACK_DIAGNOSTIC)
#error "Review or isolated read-only diagnostic only; do not link into installed services"
#endif
#include "native_readback_review.h"
#include "fw4_policy_review.h"
#include "netifd_wan_review.h"
#include "uplink_observation.h"
#include "web_listener_observe.h"
#include "dhcp_identity.h"
#include "dhcp_dns_observe.h"
#include "nds_config_review.h"
#ifdef NF_NATIVE_READBACK_DIAGNOSTIC
#include "native_link_sample.h"
#endif
#include "nds_absence_review.h"
#include "network_policy_review.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/memfd.h>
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
typedef enum { READ_NFT,READ_DNS,READ_NDS,READ_CONTROL,READ_WAN,READ_WEB,READ_STOCK_WEB,READ_NETWORK,READ_FW_CONFIG,READ_DHCP_CONFIG,READ_WWAN,READ_WIRELESS } read_op;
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
 int fd=(int)syscall(SYS_memfd_create,"nf-readback",MFD_CLOEXEC|MFD_ALLOW_SEALING);
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);
 if(fd<0||null<0){if(fd>=0)close(fd);if(null>=0)close(null);return 0;}
 char *const nft[]={"/usr/sbin/nft","-j","list","ruleset",NULL};
 char *const dns[]={"/bin/ubus","call","service","list","{\"name\":\"dnsmasq\"}",NULL};
 char *const nds[]={"/bin/ubus","call","service","list","{\"name\":\"opennds\"}",NULL};
 char *const ctl[]={"/usr/libexec/netflow-candidate/reconcile-nds","--nds-ready",NULL};
 char *const wan[]={"/bin/ubus","call","network.interface.wan","status",NULL};
 char *const web[]={"/bin/ubus","call","service","list","{\"name\":\"netflow-web\"}",NULL};
 char *const stock[]={"/bin/ubus","call","service","list","{\"name\":\"uhttpd\"}",NULL};
 char *const network[]={"/bin/ubus","call","network.interface","dump",NULL};
 char *const fwconfig[]={"/sbin/uci","-q","show","firewall",NULL};
 char *const dhcpconfig[]={"/sbin/uci","-q","show","dhcp",NULL};
 char *const wwan[]={"/bin/ubus","call","network.interface.wwan","status",NULL};
 char *const wireless[]={"/bin/ubus","call","network.wireless","status",NULL};
 char *const *argv=op==READ_WIRELESS?wireless:op==READ_NFT?nft:op==READ_DNS?dns:op==READ_NDS?nds:op==READ_WAN?wan:op==READ_WEB?web:op==READ_STOCK_WEB?stock:op==READ_NETWORK?network:op==READ_FW_CONFIG?fwconfig:op==READ_DHCP_CONFIG?dhcpconfig:op==READ_WWAN?wwan:ctl;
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
 /* A successful child exit cannot prove a bounded output was complete.
  * Reject saturation, and seal the capture before inspection so remaining
  * writable descriptors cannot mutate the observed byte stream. This is
  * not a proof that no descendant contributed before sealing. */
 if(ok&&before(end)&&
    !fcntl(fd,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL)&&
    !fstat(fd,&st)&&st.st_size>=0&&(uint64_t)st.st_size<cap-1){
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
/* Exact empty-heartbeat fw4 prefix, without a topology-guard claim. */
int nf_native_fw4_policy_observe(int64_t end_ms){
 char *buf=malloc(NF_CAPTURE_MAX+1);
 if(!buf)return 0;
 size_t n;
 int ok=capture(READ_NFT,buf,NF_CAPTURE_MAX+1,&n,end_ms)&&
        nf_fw4_policy_parse(buf,n)&&before(end_ms);
 free(buf);return ok;
}
/* Same native snapshot for installed fixed guard and (when requested)
 * exact empty-heartbeat fw4 policy. No topology or continuous proof. */
int nf_native_tx_guard_observe(int require_fw4,int64_t end_ms){
 if(require_fw4!=0&&require_fw4!=1)return 0;
 char *buf=malloc(NF_CAPTURE_MAX+1);if(!buf)return 0;
 size_t n;
 int ok=capture(READ_NFT,buf,NF_CAPTURE_MAX+1,&n,end_ms)&&
  nf_tx_guard_policy_parse(buf,n)&&(!require_fw4||nf_fw4_policy_parse(buf,n))&&before(end_ms);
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
static int stock_absent(const char *buf,size_t n){
 size_t a=0,b=n;
 while(a<b&&(buf[a]==' '||buf[a]=='\n'||buf[a]=='\r'||buf[a]=='\t'))a++;
 while(b>a&&(buf[b-1]==' '||buf[b-1]=='\n'||buf[b-1]=='\r'||buf[b-1]=='\t'))b--;
 if(b-a<2||buf[a++]!='{'||buf[--b]!='}')return 0;
 while(a<b&&(buf[a]==' '||buf[a]=='\n'||buf[a]=='\r'||buf[a]=='\t'))a++;
 return a==b;
}
nf_service_inventory_state nf_native_web_inventory(nf_web_pids *out,int64_t end){
 if(!out)return NF_SERVICE_UNKNOWN;
 *out=(nf_web_pids){0};
 char *buf=malloc(65537);if(!buf)return NF_SERVICE_UNKNOWN;
 size_t len;nf_service_inventory_state state=NF_SERVICE_UNKNOWN;
 if(capture(READ_STOCK_WEB,buf,65537,&len,end)&&stock_absent(buf,len)&&
    capture(READ_WEB,buf,65537,&len,end))state=nf_web_service_parse(buf,len,out);
 if(!before(end)){*out=(nf_web_pids){0};state=NF_SERVICE_UNKNOWN;}
 free(buf);return state;
}
int nf_native_web_status(int ready,int64_t end){
 if(ready!=0&&ready!=1)return 0;
 nf_web_pids a,b;uint64_t ag=0,pg=0,ag2=0,pg2=0;
 nf_service_inventory_state state=nf_native_web_inventory(&a,end);
 if(!ready)return state==NF_SERVICE_UNREGISTERED&&nf_uhttpd_absence_observe(end)==1&&
     nf_web_listener_observe(0,end)==1&&nf_native_web_inventory(&b,end)==NF_SERVICE_UNREGISTERED&&
     nf_uhttpd_absence_observe(end)==1&&before(end);
 return state==NF_SERVICE_RUNNING&&nf_uhttpd_generation(a.admin,end,&ag)==1&&ag&&
    nf_uhttpd_generation(a.portal,end,&pg)==1&&pg&&nf_web_listener_exclusive(a.admin,a.portal,end)==1&&
    nf_native_web_inventory(&b,end)==NF_SERVICE_RUNNING&&a.admin==b.admin&&a.portal==b.portal&&
    nf_uhttpd_generation(b.admin,end,&ag2)==1&&ag==ag2&&
    nf_uhttpd_generation(b.portal,end,&pg2)==1&&pg==pg2&&before(end);
}
int nf_native_offload_config(int64_t end){
 char *buf=malloc(65537);if(!buf)return 0;
 size_t len;int ok=capture(READ_FW_CONFIG,buf,65537,&len,end)&&nf_offload_config_parse(buf,len)&&before(end);
 volatile char *wipe=buf;for(size_t i=0;i<65537;i++)wipe[i]=0;
 free(buf);return ok;
}
int nf_native_network_profile(int guest,int64_t end){
 if(guest!=0&&guest!=1)return 0;
 char *buf=malloc(65537);if(!buf)return 0;
 size_t len;int ok=capture(READ_NETWORK,buf,65537,&len,end)&&nf_network_inventory_parse(buf,len,guest)&&
    nf_ipv6_kernel_observe(end)==1&&nf_native_wired_status(guest,end)==1&&
    capture(READ_NETWORK,buf,65537,&len,end)&&nf_network_inventory_parse(buf,len,guest)&&before(end);
 free(buf);return ok;
}
int nf_native_mode_dhcp_policy(nf_uplink mode,int guest,int64_t end){
 if(guest!=0&&guest!=1)return 0;
 char *buf=malloc(65537);if(!buf)return 0;
 size_t len;int ok=capture(READ_DHCP_CONFIG,buf,65537,&len,end)&&
    nf_dhcp_mode_policy_parse(buf,len,mode,guest)&&before(end);
 /* UCI output is private, never log even rejected input. */
 volatile char *wipe=buf;for(size_t i=0;i<65537;i++)wipe[i]=0;
 free(buf);return ok;
}

int nf_native_dhcp_policy(int guest,int64_t end){
 return nf_native_mode_dhcp_policy(NF_WIRED_DHCP,guest,end);
}
/* Review-only additional modes, deliberately NOT a readiness or activation
 * provider. Fixed logical status command; trusted expected device is never
 * passed to command argv. No radio/PPP session proof from this observation. */
int nf_native_mode_uplink_observe(nf_uplink mode,const char *device,int guest,int64_t end){
 if(!device||(mode!=NF_WIRED_DHCP&&mode!=NF_WIRED_PPPOE&&mode!=NF_WISP_DHCP)||(guest!=0&&guest!=1))return 0;
 char *buf=malloc(65537);if(!buf)return 0;
 read_op op=mode==NF_WISP_DHCP?READ_WWAN:READ_WAN;
 size_t len;nf_netifd_wan a,b;
 int ok=capture(op,buf,65537,&len,end)&&nf_netifd_mode_parse(buf,len,mode,device,guest,&a)&&
    nf_observe_mode_uplink_match(mode,device,guest,a.local,a.prefix,a.gateway,end)==1&&
    capture(op,buf,65537,&len,end)&&nf_netifd_mode_parse(buf,len,mode,device,guest,&b)&&
    !strcmp(a.local,b.local)&&!strcmp(a.gateway,b.gateway)&&!strcmp(a.server,b.server)&&
    a.prefix==b.prefix&&a.lease==b.lease&&before(end);
 volatile char *wipe=buf;for(size_t i=0;i<65537;i++)wipe[i]=0;
 free(buf);return ok;
}
int nf_native_mode_network_observe(nf_uplink mode,const char *device,int guest,int64_t end){
 if(!device||(guest!=0&&guest!=1))return 0;
 char *buf=malloc(65537);if(!buf)return 0;
 size_t len;int ok=capture(READ_NETWORK,buf,65537,&len,end)&&nf_network_mode_inventory_parse(buf,len,mode,device,guest)&&
    nf_ipv6_kernel_observe(end)==1&&nf_native_mode_uplink_observe(mode,device,guest,end)&&
    capture(READ_NETWORK,buf,65537,&len,end)&&nf_network_mode_inventory_parse(buf,len,mode,device,guest)&&before(end);
 volatile char *wipe=buf;for(size_t i=0;i<65537;i++)wipe[i]=0;
 free(buf);return ok;
}
int nf_native_mode_policy_observe(nf_uplink mode,const char *device,int guest,
 const nf_bridge_member *members,unsigned count,int64_t end){
 if(!before(end))return 0;
 return nf_native_mode_dhcp_policy(mode,guest,end)&&
    nf_observe_mode_bridge_membership(mode,device,guest,members,count,end)&&
    nf_native_mode_network_observe(mode,device,guest,end)&&
    nf_observe_mode_bridge_membership(mode,device,guest,members,count,end)&&
    nf_native_mode_dhcp_policy(mode,guest,end)&&before(end);
}

#ifdef NF_NATIVE_READBACK_DIAGNOSTIC
static int wireless_map(nf_uplink mode,int guest,const nf_wireless_intent *intent,nf_wireless_map *out,int64_t end){
 char *buf=malloc(65537);if(!buf)return 0;
 size_t n;
 int ok=capture(READ_WIRELESS,buf,65537,&n,end)&&nf_wireless_map_parse_bound(buf,n,mode,guest,intent,out);
 volatile char *wipe=buf;for(size_t i=0;i<65537;i++)wipe[i]=0;
 free(buf);return ok&&before(end);
}
/* Cross-check reported wireless names against sampled kernel radio links,
 * exact managed bridge membership, netifd uplink and kernel addresses.
 * PPP type/session presence is supplemental, not channel ownership.
 * No claim of actual authenticated WISP association or PPP session binding. */
int nf_native_topology_sample(nf_uplink mode,int guest,const nf_wireless_intent *intent,int64_t end){
 nf_wireless_map a,b;
 if(!wireless_map(mode,guest,intent,&a,end)||!nf_wireless_links_sample(&a,mode,guest,end))return 0;
 const char *device=mode==NF_WISP_DHCP?a.station:mode==NF_WIRED_PPPOE?"pppoe-wan":"wan";
 nf_bridge_member members[6];unsigned n=guest?6:4;
 for(unsigned i=0;i<n;i++)members[i]=(nf_bridge_member){a.ap[i],(nf_bridge_zone)(1+i/2)};
 return (mode!=NF_WIRED_PPPOE||nf_pppoe_link_sample(end))&&
  nf_native_mode_policy_observe(mode,device,guest,members,n,end)&&
  wireless_map(mode,guest,intent,&b,end)&&!memcmp(&a,&b,sizeof a)&&
  nf_wireless_links_sample(&b,mode,guest,end)&&
  (mode!=NF_WIRED_PPPOE||nf_pppoe_link_sample(end))&&before(end);
}
/* Actual sampled services, never a substitute for loaded config/packets,
 * continuous ownership, stock IPv6/odhcpd or end-to-end proof. */
int nf_native_dns_sample(nf_uplink mode,int guest,int64_t end){
 pid_t p=0,q=0;uint64_t a=0,b=0;
 return nf_native_mode_dhcp_policy(mode,guest,end)&&
  nf_native_service_pid(NF_SERVICE_DNSMASQ,&p,end)==NF_SERVICE_RUNNING&&
  nf_dnsmasq_generation(p,end,&a)==1&&a&&nf_dhcp_dns_exclusive_observe(p,guest,end)&&
  nf_native_service_pid(NF_SERVICE_DNSMASQ,&q,end)==NF_SERVICE_RUNNING&&p==q&&
  nf_dnsmasq_generation(q,end,&b)==1&&a==b&&
  nf_dhcp_dns_exclusive_observe(q,guest,end)&&nf_native_mode_dhcp_policy(mode,guest,end)&&before(end);
}
/* Only sampled pinned config, process generation and control readiness.
 * Not a proof that the daemon loaded the file or serves authenticated FAS. */
int nf_native_nds_sample(int64_t end){
 pid_t p=0,q=0;uint64_t a=0,b=0;
 return nf_native_service_pid(NF_SERVICE_OPENNDS,&p,end)==NF_SERVICE_RUNNING&&
  nf_opennds_generation(p,end,&a)==1&&a&&nf_nds_config_observe(end)&&
  nf_native_nds_control_ready(end)&&
  nf_native_service_pid(NF_SERVICE_OPENNDS,&q,end)==NF_SERVICE_RUNNING&&p==q&&
  nf_opennds_generation(q,end,&b)==1&&a==b&&nf_nds_config_observe(end)&&before(end);
}

#endif
