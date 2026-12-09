#define _GNU_SOURCE
/* Firmware candidate. Never run on the current production router. */
#include "refresh.h"
#include "service_loop.h"
#include "usage_buffer.h"
#include "accounting_settings.h"
#include "traffic_cache.h"
#include "nds_adapter.h"
#include "runtime_tx_gate.h"
#ifdef NF_RUNTIME_FW4_READBACK
#include "fw4_policy_review.h"
#ifdef NF_RUNTIME_WIRED_UPLINK
#include "runtime_uplink.h"
#include "netifd_wan_review.h"
#include "native_link_sample.h"
#include "uplink_observation.h"
#include "nds_config_review.h"
#include "service_inventory_review.h"
#include "dhcp_identity.h"
#include "nds_peer.h"
#endif
#endif
#include <json-c/json.h>
#include <arpa/inet.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <linux/memfd.h>
#include <limits.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#ifndef NF_STATE_DIR
#define NF_STATE_DIR "/etc/netflow"
#endif
#ifndef NF_GATEWAY
#define NF_GATEWAY "10.77.30.1"
#endif
#ifndef NF_WAN
#define NF_WAN "wan"
#endif
#ifndef NF_NFT_PATH
#define NF_NFT_PATH "/usr/sbin/nft"
#endif
#ifndef NF_IP_PATH
#define NF_IP_PATH "/usr/sbin/ip"
#endif
#ifndef NF_FW4_GATE
#define NF_FW4_GATE 1
#endif
#ifndef NF_NDS_ENABLED
#define NF_NDS_ENABLED 0
#endif
#ifndef NF_NDSCTL_PATH
#define NF_NDSCTL_PATH "/usr/bin/ndsctl"
#endif
#define CAP 1048576
#define MAX_CUSTOMERS 512
#define MAX_OBS 254
static volatile sig_atomic_t stopping;
static void stop(int sig){(void)sig;stopping=1;}
static int64_t mono(void *p){(void)p;struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;}
static int waitms(unsigned n,void *p){(void)p;struct timespec t={n/1000,(long)(n%1000)*1000000};return !nanosleep(&t,NULL)||stopping;}
static int stopped(void *p){(void)p;return stopping;}
typedef enum {APPLY,COUNTERS,NEIGHBORS,GATE,RUNTIME_L2,RUNTIME_FORWARD,RUNTIME_WAN,RUNTIME_FLOWTABLES,RUNTIME_NDS_SERVICE,RUNTIME_TABLES,NDS_JSON,NDS_AUTH,NDS_DEAUTH} op;
/* Fixed argv, bounded input/output, no shell. Private caller only. */
static int execute_arg(op which,FILE *batch,char *out,size_t cap,const char *mac){
 if(!out||cap<2||cap>CAP+1||which<APPLY||which>NDS_DEAUTH)return 0;
 char canonical[18];if(which>=NDS_AUTH){if(!mac||!nf_mac_normalize(mac,canonical)||strcmp(mac,canonical))return 0;}else if(mac)return 0;
 out[0]=0;struct stat st;int in=-1;
 if(which==APPLY){if(!batch||fflush(batch)||fseek(batch,0,SEEK_SET))return 0;in=fileno(batch);if(fstat(in,&st)||!S_ISREG(st.st_mode)||st.st_size<1||st.st_size>CAP)return 0;}else if(batch)return 0;
 /* A successful child exit is not proof of complete output. Use the
  * same sealed, bounded capture contract as native readback. Require
  * ordinary stdio descriptors so dup2 cannot alias private descriptors. */
 for(int i=0;i<3;i++)if(fcntl(i,F_GETFD)<0)return 0;
 int capture=(int)syscall(SYS_memfd_create,"nf-runtime",MFD_CLOEXEC|MFD_ALLOW_SEALING);
 int null=open("/dev/null",O_RDWR|O_CLOEXEC);
 if(capture<0||null<0){if(capture>=0)close(capture);if(null>=0)close(null);return 0;}
 char *const apply[]={NF_NFT_PATH,"-f","-",NULL};char *const counters[]={NF_NFT_PATH,"-j","list","counters","table","inet","nf_guard",NULL};char *const neighbors[]={NF_IP_PATH,"-j","-4","neigh","show","dev","br-subscriber",NULL};
#ifdef NF_RUNTIME_FW4_READBACK
 char *const gate[]={NF_NFT_PATH,"-j","list","table","inet","fw4",NULL};
#else
 char *const gate[]={NF_NFT_PATH,"-j","list","set","inet","fw4","nf_alive",NULL};
#endif
 char *const l2[]={NF_NFT_PATH,"-j","list","table","bridge","nf_l2",NULL};
 char *const forward[]={NF_NFT_PATH,"-j","list","chain","inet","nf_guard","forward",NULL};
 char *const flowtables[]={NF_NFT_PATH,"-j","list","flowtables",NULL};
 char *const ndsservice[]={"/bin/ubus","call","service","list","{\"name\":\"opennds\"}",NULL};
 char *const tables[]={NF_NFT_PATH,"-j","list","tables",NULL};
 char *const wanstatus[]={"/bin/ubus","call","network.interface.wan","status",NULL};
 char *const ndsjson[]={NF_NDSCTL_PATH,"json",NULL};char *const ndsauth[]={NF_NDSCTL_PATH,"auth",canonical,NULL};char *const ndsdeauth[]={NF_NDSCTL_PATH,"deauth",canonical,NULL};char *const env[]={"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL=C",NULL};
 int64_t start=mono(NULL),budget=which>=NDS_JSON?1000:2000;
 if(start<0||start>INT64_MAX-budget){close(null);close(capture);return 0;}
 int64_t deadline=start+budget;pid_t parent=getpid(),pid=fork();
 if(pid==0){
  struct rlimit lim={cap-1,cap-1};
  if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent||setpgid(0,0)||
     chdir("/")||setrlimit(RLIMIT_FSIZE,&lim)||dup2(in<0?null:in,0)<0||
     dup2(capture,1)<0||dup2(null,2)<0||syscall(SYS_close_range,3u,UINT_MAX,0u))_exit(126);
  char *const *argv=which==APPLY?apply:which==COUNTERS?counters:which==NEIGHBORS?neighbors:which==GATE?gate:which==RUNTIME_L2?l2:which==RUNTIME_FORWARD?forward:which==RUNTIME_WAN?wanstatus:which==RUNTIME_FLOWTABLES?flowtables:which==RUNTIME_NDS_SERVICE?ndsservice:which==RUNTIME_TABLES?tables:which==NDS_JSON?ndsjson:which==NDS_AUTH?ndsauth:ndsdeauth;
#ifdef NF_RUNTIME_EXEC_FIXTURE
  execve("/proc/self/exe",argv,env);
#else
  execve(argv[0],argv,env);
#endif
  _exit(127);
 }
 close(null);int status=0,ok=0,owned=pid>0;const char *why="fork";
 if(pid>0){
  if(setpgid(pid,pid)&&errno!=EACCES&&errno!=ESRCH){why="group";goto cleanup;}
  for(;;){
   int64_t now=mono(NULL);
   if(now<start||now>=deadline){why=now<start?"clock":"timeout";break;}
   pid_t got=waitpid(pid,&status,WNOHANG);
   if(got==pid){owned=0;ok=WIFEXITED(status)&&WEXITSTATUS(status)==0;
    why=ok?"output":WIFEXITED(status)?"exit":"signal";break;}
   if(got<0&&errno!=EINTR){if(errno==ECHILD)owned=0;why="wait";break;}
   struct timespec pause={0,10000000};nanosleep(&pause,NULL);
  }
 }
 cleanup:
 if(owned){kill(-pid,SIGKILL);kill(pid,SIGKILL);while(waitpid(pid,NULL,0)<0&&errno==EINTR){}}
 /* Reject exactly saturated output and prevent any late writes from a
  * surviving descriptor. A seal is not a proof of daemon provenance. */
 if(ok&&!fcntl(capture,F_ADD_SEALS,F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL)&&
    !fstat(capture,&st)&&st.st_size>=0&&(uint64_t)st.st_size<cap-1){
  size_t n=(size_t)st.st_size;
  int64_t last;
  if(pread(capture,out,n,0)!=(ssize_t)n||memchr(out,0,n)||
     (last=mono(NULL))<start||last>=deadline)ok=0;
  else out[n]=0;
 }else ok=0;
 if(!ok){
  out[0]=0;
  /* Fixed diagnostic categories only. Never emit MAC, argv, raw daemon
   * responses, stderr, FAS key or token. Execution deadlines unchanged. */
  if(which>=NDS_JSON){
   int64_t ended=mono(NULL);
   fprintf(stderr,"netflow: ndsctl %s failure=%s elapsed_ms=%"PRId64" status=%d\n",
    which==NDS_JSON?"snapshot":which==NDS_AUTH?"auth":"deauth",why,
    ended>=start?ended-start:-1,
    !strcmp(why,"exit")?WEXITSTATUS(status):!strcmp(why,"signal")&&WIFSIGNALED(status)?WTERMSIG(status):-1);
  }
 }
 close(capture);return ok;
}
static int execute(op which,FILE *batch,char *out,size_t cap){return execute_arg(which,batch,out,cap,NULL);}
#ifdef NF_RUNTIME_FW4_READBACK
/* Sample fw4 and global flowtable inventory without dumping per-customer
 * rule/counter state. Reuse caller buffer and existing bounded executor. */
static int runtime_fw4_ok(char *buf){
 return execute(GATE,NULL,buf,262145)&&nf_fw4_runtime_policy_parse(buf,strlen(buf))&&
        execute(RUNTIME_FLOWTABLES,NULL,buf,16385)&&nf_runtime_no_flowtables_parse(buf,strlen(buf));
}
static int runtime_guards_ok(char *buf,const char *wan){
 return execute(RUNTIME_L2,NULL,buf,16385)&&nf_runtime_guard_policy_parse(buf,strlen(buf),1,wan)&&
        execute(RUNTIME_FORWARD,NULL,buf,16385)&&nf_runtime_guard_policy_parse(buf,strlen(buf),0,wan);
}
#endif
static int batch_text(const char *s){FILE *f=tmpfile();char out[128];if(!f)return 0;int ok=fputs(s,f)>=0&&execute(APPLY,f,out,sizeof out);fclose(f);return ok;}
static int guard(void *p){(void)p;return batch_text("destroy table inet nf_boot\nadd table inet nf_boot\nadd chain inet nf_boot input { type filter hook input priority -10; policy accept; }\nadd chain inet nf_boot forward { type filter hook forward priority -10; policy accept; }\nadd rule inet nf_boot input iifname \"br-subscriber\" drop\nadd rule inet nf_boot forward iifname \"br-subscriber\" drop\nadd rule inet nf_boot forward oifname \"br-subscriber\" drop\ndestroy table bridge nf_boot_l2\nadd table bridge nf_boot_l2\nadd chain bridge nf_boot_l2 forward { type filter hook forward priority -10; policy accept; }\nadd rule bridge nf_boot_l2 forward meta ibrname \"br-subscriber\" drop\nadd rule bridge nf_boot_l2 forward meta obrname \"br-subscriber\" drop\n");}
static int unguard(void){return batch_text("destroy table inet nf_boot\ndestroy table bridge nf_boot_l2\n");}
typedef struct {sqlite3 *db;nf_installed inv[MAX_CUSTOMERS];size_t n;int64_t gen,tick_start;int guarded;char *json;nf_observation obs[MAX_OBS];char mac[MAX_OBS][18];size_t no;nf_sample latest[MAX_CUSTOMERS];nf_usage_buffer buffer;nf_accounting_settings cadence;int64_t last_collection_ms;int accounting_ready,cache_dir,state_dir;
#ifdef NF_RUNTIME_WIRED_UPLINK
 int managed;nf_runtime_uplink uplink;pid_t nds_pid;uint64_t nds_generation;
#endif
} service;
static const char *runtime_wan(const service *c){
#ifdef NF_RUNTIME_WIRED_UPLINK
 if(c->managed)return nf_runtime_uplink_device(c->uplink.profile.mode);
#else
 (void)c;
#endif
 return NF_WAN;
}
#ifdef NF_RUNTIME_WIRED_UPLINK
static int runtime_profile(service *c,nf_runtime_uplink *out){
 int dir=open("/etc/config",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(dir<0)return 0;
 int ok=nf_runtime_offload_read(dir,c->json)&&nf_runtime_uplink_read(dir,out,c->json);close(dir);return ok;
}
/* Guarded native mode only. Fixed netifd call and actual kernel route/link
 * readback, no request-supplied interface. PPPoE session inventory is
 * supplemental and does not prove exact pppd/channel ownership. */
static int runtime_uplink_ok(service *c){
 int enabled=nf_runtime_tx_enabled(c->state_dir);
 if(enabled<0||enabled!=c->managed)return 0;
 if(!enabled)return 1;
 nf_runtime_uplink a,b;nf_netifd_wan status;
 const char *device=runtime_wan(c);int64_t start=mono(NULL);
 if(!device||start<0||start>INT64_MAX-3500)return 0;
 int64_t end=start+3500;
 int ok=runtime_profile(c,&a)&&nf_runtime_uplink_same(&a,&c->uplink)&&
  execute(RUNTIME_WAN,NULL,c->json,65537)&&
  nf_netifd_mode_parse(c->json,strlen(c->json),a.profile.mode,device,a.profile.guest,&status)&&
  nf_observe_mode_uplink_match(a.profile.mode,device,a.profile.guest,status.local,status.prefix,status.gateway,end)&&
  (a.profile.mode!=NF_WIRED_PPPOE||nf_pppoe_link_sample(end))&&
  runtime_profile(c,&b)&&nf_runtime_uplink_same(&a,&b);
 volatile char *wipe=c->json;for(size_t i=0;i<65537;i++)wipe[i]=0;
 int64_t last=mono(NULL);return ok&&last>=start&&last<end;
}
#endif
#ifdef NF_RUNTIME_WIRED_UPLINK
/* Recovery-enabled NDS mode: require actual pinned configuration, a single
 * running procd registration, matching kernel process generation, and the
 * expected nft table. Neither service PID nor table name alone suffices.
 * Read-only sampled evidence, not authenticated control socket provenance. */
static int runtime_nds_sample(service *c,int compare){
 if(!NF_NDS_ENABLED||!c->managed)return 1;
 int64_t start=mono(NULL);if(start<0||start>INT64_MAX-4500)return 0;
 int64_t end=start+4500;pid_t pid=0;uint64_t a=0,b=0;
 int ok=nf_nds_config_observe(end)&&
  execute(RUNTIME_NDS_SERVICE,NULL,c->json,65537)&&
  nf_service_inventory_parse(NF_SERVICE_OPENNDS,c->json,strlen(c->json),&pid)==NF_SERVICE_RUNNING&&
  nf_opennds_generation(pid,end,&a)&&a&&
  execute(RUNTIME_TABLES,NULL,c->json,16385)&&
  nf_runtime_nds_table_parse(c->json,strlen(c->json))&&
  nf_opennds_generation(pid,end,&b)&&a==b&&nf_nds_config_observe(end);
 volatile char *wipe=c->json;for(size_t i=0;i<65537;i++)wipe[i]=0;
 int64_t last=mono(NULL);
 if(!ok||last<start||last>=end||(compare&&(pid!=c->nds_pid||a!=c->nds_generation)))return 0;
 c->nds_pid=pid;c->nds_generation=a;return 1;
}
static int runtime_nds_same(service *c,int64_t end){
 if(!NF_NDS_ENABLED||!c->managed)return 1;
 uint64_t current=0;
 return c->nds_generation&&nf_opennds_generation(c->nds_pid,end,&current)&&current==c->nds_generation;
}
#endif
static int read_inventory(sqlite3 *db,nf_installed *p,size_t *n){sqlite3_stmt *s=NULL;size_t k=0;int rc,ok=0;if(sqlite3_prepare_v2(db,"SELECT id,down_kbps,up_kbps FROM customers ORDER BY id",-1,&s,NULL)!=SQLITE_OK)goto done;while((rc=sqlite3_step(s))==SQLITE_ROW){int64_t id=sqlite3_column_int64(s,0),d=sqlite3_column_int64(s,1),u=sqlite3_column_int64(s,2);if(k==MAX_CUSTOMERS||id<=0||d<0||d>10000000||u<0||u>10000000||sqlite3_column_type(s,1)!=SQLITE_INTEGER||sqlite3_column_type(s,2)!=SQLITE_INTEGER)goto done;p[k++]=(nf_installed){id,(int)d,(int)u};}if(rc==SQLITE_DONE){*n=k;ok=1;}done:sqlite3_finalize(s);return ok;}
static int layout(service *c){FILE *f=tmpfile();char out[128];if(!f)return 0;int ok=0;if(!nf_nft_render(f,runtime_wan(c),NF_GATEWAY,NULL,0))goto done;
 for(size_t i=0;i<c->n;i++){const nf_installed *g=&c->inv[i];int64_t id=g->id;
 if(fprintf(f,"add set inet nf_guard u_%"PRId64" { type ether_addr . ipv4_addr; flags timeout; }\nadd set inet nf_guard d_%"PRId64" { type ipv4_addr; flags timeout; }\nadd chain inet nf_guard cu_%"PRId64"\nadd chain inet nf_guard cd_%"PRId64"\nadd counter inet nf_guard up_%"PRId64"\nadd counter inet nf_guard down_%"PRId64"\ninsert rule inet nf_guard upload ether saddr . ip saddr @u_%"PRId64" jump cu_%"PRId64"\ninsert rule inet nf_guard download ip daddr @d_%"PRId64" jump cd_%"PRId64"\n",id,id,id,id,id,id,id,id,id,id)<0)goto done;
 if(g->up_kbps&&fprintf(f,"add rule inet nf_guard cu_%"PRId64" limit rate over %"PRId64" bytes/second burst 16384 bytes drop\n",id,(int64_t)g->up_kbps*125)<0)goto done;
 if(g->down_kbps&&fprintf(f,"add rule inet nf_guard cd_%"PRId64" limit rate over %"PRId64" bytes/second burst 16384 bytes drop\n",id,(int64_t)g->down_kbps*125)<0)goto done;
 if(fprintf(f,"add rule inet nf_guard cu_%"PRId64" counter name up_%"PRId64" accept\nadd rule inet nf_guard cd_%"PRId64" counter name down_%"PRId64" accept\n",id,id,id,id)<0)goto done;
 }ok=execute(APPLY,f,out,sizeof out);done:fclose(f);return ok;}
static int generation(service *c){sqlite3_stmt *s=NULL;int ok=0;int64_t at=0;if(sqlite3_prepare_v2(c->db,"SELECT COALESCE(MAX(generation),0),COALESCE(MAX(sampled_at),0) FROM usage_checkpoints",-1,&s,NULL)!=SQLITE_OK)goto done;if(sqlite3_step(s)==SQLITE_ROW){int64_t g=sqlite3_column_int64(s,0);at=sqlite3_column_int64(s,1);if(g>=0&&g<INT64_MAX){c->gen=g+1;ok=1;}}done:sqlite3_finalize(s);
 if(!ok)return 0;
 int64_t now=time(NULL);if(now<at)return 0;
 if(now==at){struct timespec pause={1,100000000};while(nanosleep(&pause,&pause)&&errno==EINTR){}}
 return time(NULL)>at;
}
static int counters(service *c,int64_t now,int64_t scheduled_ms){if(scheduled_ms<0)return 0;if(!execute(COUNTERS,NULL,c->json,CAP+1))return 0;nf_sample samples[MAX_CUSTOMERS];if(!nf_counter_samples(c->json,strlen(c->json),c->inv,c->n,c->gen,now,samples))return 0;int64_t ms=mono(NULL);if(!nf_buffer_sample(&c->buffer,c->db,samples,c->n,ms,(int64_t)c->cadence.checkpoint*1000))return 0;c->last_collection_ms=scheduled_ms;
 nf_traffic_cache v={c->gen,now,ms,(int64_t)c->n,0,0};for(size_t i=0;i<c->n;i++){v.up+=samples[i].up_bytes;v.down+=samples[i].down_bytes;}
 /* Telemetry is not an access-control dependency. Invalidate on failure. */
 if(!nf_cache_write(c->cache_dir,&v))nf_cache_clear(c->cache_dir);
 return 1;}
static int neighbors(service *c,int64_t now){if(!execute(NEIGHBORS,NULL,c->json,CAP+1))return 0;struct json_tokener *t=json_tokener_new_ex(16);if(!t)return 0;json_tokener_set_flags(t,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);size_t len=strlen(c->json);json_object *a=json_tokener_parse_ex(t,c->json,(int)len);int ok=0;c->no=0;
 if(!a||json_tokener_get_error(t)!=json_tokener_success||json_tokener_get_parse_end(t)!=len||!json_object_is_type(a,json_type_array)||json_object_array_length(a)>MAX_OBS)goto done;
 for(size_t i=0;i<json_object_array_length(a);i++){json_object *o=json_object_array_get_idx(a,i),*dst,*ll,*state;if(!json_object_object_get_ex(o,"state",&state)||!json_object_is_type(state,json_type_array)||json_object_array_length(state)!=1)continue;json_object *v=json_object_array_get_idx(state,0);if(!json_object_is_type(v,json_type_string)||strcmp(json_object_get_string(v),"REACHABLE"))continue;if(!json_object_object_get_ex(o,"dst",&dst)||!json_object_object_get_ex(o,"lladdr",&ll)||!json_object_is_type(dst,json_type_string)||!json_object_is_type(ll,json_type_string))goto done;const char *ip=json_object_get_string(dst),*m=json_object_get_string(ll);struct in_addr addr;if(strlen(ip)>15||inet_pton(AF_INET,ip,&addr)!=1||!nf_mac_normalize(m,c->mac[c->no]))goto done;strcpy(c->obs[c->no].ip,ip);c->obs[c->no].observed_at=now;c->no++;}ok=1;done:if(a)json_object_put(a);json_tokener_free(t);return ok;}
static int resolve(const char *ip,char mac[18],void *ctx){service *c=ctx;for(size_t i=0;i<c->no;i++)if(!strcmp(c->obs[i].ip,ip)){/* Revalidate against kernel before granting. */char actual[18];int rc=nf_kernel_resolve(ip,actual,NULL);if(rc!=1)return rc;if(strcmp(actual,c->mac[i]))return 0;memcpy(mac,actual,18);return 1;}return 0;}
static int sink(FILE *f,void *ctx){service *c=ctx;int64_t now=mono(NULL);char out[128];/* Conservative lease budget: render deducts 10 seconds; apply <=2s. */if(now<c->tick_start||now-c->tick_start>7000)return 0;
 if(NF_FW4_GATE){
#ifdef NF_RUNTIME_FW4_READBACK
  if(!runtime_fw4_ok(c->json)||!runtime_guards_ok(c->json,runtime_wan(c)))return 0;
#ifdef NF_RUNTIME_WIRED_UPLINK
  if(!runtime_uplink_ok(c)||!runtime_nds_sample(c,0))return 0;
#endif
  now=mono(NULL);if(now<c->tick_start||now-c->tick_start>7000)return 0;
#endif
  if(fseek(f,0,SEEK_END)||fputs("flush set inet fw4 nf_alive\nadd element inet fw4 nf_alive { \"br-subscriber\" timeout 12s }\n",f)<0)return 0;}
 return execute(APPLY,f,out,sizeof out);}
static int failure(const char *stage){fprintf(stderr,"netflow: %s failed; deny guard required\n",stage);return 0;}
static int nds_bound(const nf_binding *b,size_t n,void *ctx){
 service *c=ctx;if(!NF_NDS_ENABLED)return 1;
 /* Policy has already applied, NDS is secondary. Never extend a grant here.
  * Limit total command time by the original tick and cap mutations to four. */
 int64_t ms=mono(NULL);if(ms<c->tick_start||ms-c->tick_start>=5000)return 0;
#ifdef NF_RUNTIME_WIRED_UPLINK
 if(!runtime_nds_same(c,c->tick_start+5000))return failure("nds instance changed");
#endif
#ifdef NF_RUNTIME_WIRED_UPLINK
 if(c->managed){
  if(!nf_nds_peer_request(c->nds_pid,NF_NDS_PEER_JSON,NULL,c->json,CAP+1,c->tick_start+5000)||
     !runtime_nds_same(c,c->tick_start+5000))return failure("nds authenticated snapshot");
 }else
#endif
 if(!execute(NDS_JSON,NULL,c->json,CAP+1))return failure("nds snapshot command");
 nf_nds_observed clients[NF_NDS_MAX_CLIENTS];nf_nds_action actions[NF_NDS_MAX_CLIENTS];size_t nc=0,na=0;
 if(!nf_nds_parse(c->json,strlen(c->json),NF_GATEWAY,clients,NF_NDS_MAX_CLIENTS,&nc))return failure("nds snapshot validation");
 if(!nf_nds_plan(b,n,clients,nc,12,actions,NF_NDS_MAX_CLIENTS,&na))return failure("nds authorization plan");
 for(size_t i=0;i<na&&i<4;i++){
  ms=mono(NULL);if(ms<c->tick_start||ms-c->tick_start>=5000)return 0;
#ifdef NF_RUNTIME_WIRED_UPLINK
  if(!runtime_nds_same(c,c->tick_start+5000))return failure("nds instance changed");
#endif
  if(actions[i].authenticate){char actual[18];size_t j=0;while(j<n&&strcmp(b[j].grant.mac,actions[i].mac))j++;if(j==n||resolve(b[j].ip,actual,c)!=1||strcmp(actual,actions[i].mac))return 0;}
#ifdef NF_RUNTIME_WIRED_UPLINK
  if(c->managed){
   char reply[16];
   if(!nf_nds_peer_request(c->nds_pid,actions[i].authenticate?NF_NDS_PEER_AUTH:NF_NDS_PEER_DEAUTH,
       actions[i].mac,reply,sizeof reply,c->tick_start+5000)||
      !runtime_nds_same(c,c->tick_start+5000))return failure("nds authenticated mutation");
   continue;
  }
#endif
  char out[256],expected[96];op verb=actions[i].authenticate?NDS_AUTH:NDS_DEAUTH;
  if(!execute_arg(verb,NULL,out,sizeof out,actions[i].mac))return failure("nds mutation command");
  snprintf(expected,sizeof expected,"Client %.17s %s.\n",actions[i].mac,actions[i].authenticate?"authenticated":"deauthenticated");
  if(strcmp(out,expected))return failure("nds mutation reply");
 }
#ifdef NF_RUNTIME_WIRED_UPLINK
 if(!runtime_nds_same(c,c->tick_start+5000))return failure("nds instance changed");
#endif
 return 1;
}
static int clear(void *ctx){service *c=ctx;c->guarded=1;return guard(NULL);}
static int tick_policy(void *ctx){service *c=ctx;c->tick_start=mono(NULL);int64_t now=time(NULL);nf_installed current[MAX_CUSTOMERS];size_t n=0;if(c->tick_start<0||!read_inventory(c->db,current,&n)||n!=c->n)return 0;for(size_t i=0;i<n;i++)if(current[i].id!=c->inv[i].id||current[i].down_kbps!=c->inv[i].down_kbps||current[i].up_kbps!=c->inv[i].up_kbps)return 0;
 if(!neighbors(c,now))return 0;
 if(!nf_policy_tick_bound(c->db,c->inv,c->n,c->obs,c->no,NF_GATEWAY,24,now,10,resolve,c,sink,c,nds_bound))return failure("policy reconciliation");
 if(c->guarded){
#ifdef NF_RUNTIME_FW4_READBACK
  if(NF_FW4_GATE&&(!runtime_fw4_ok(c->json)||!runtime_guards_ok(c->json,runtime_wan(c))))return 0;
#ifdef NF_RUNTIME_WIRED_UPLINK
  if(!runtime_uplink_ok(c)||!runtime_nds_sample(c,1))return 0;
#endif
#endif
  if(!unguard())return 0;
  c->guarded=0;
 }
 /* Policy heartbeat is always refreshed first; accounting cadence never changes it. */
 if(!nf_accounting_read(c->db,&c->cadence))return 0;
 int64_t ms=mono(NULL);if(ms<c->last_collection_ms)return 0;
 if(nf_accounting_due(c->tick_start,c->last_collection_ms,c->cadence.collection)||(c->buffer.dirty&&nf_accounting_due(ms,c->buffer.last_flush_ms,c->cadence.checkpoint))){if(!counters(c,time(NULL),c->tick_start))return failure("accounting sample");}
 return 1;}
/* Hold the shared journal lease through nft grants/heartbeat, openNDS
 * mutations and boot guard removal. A writer never waits for SQLite while
 * this path tries to take its lock: lease acquisition is nonblocking. */
static int tick(void *ctx){
 service *c=ctx;int held=-1;
 int rc=nf_runtime_tx_enter(c->state_dir,&held);
 if(rc<0)return 0;
 if(!rc){
  nf_cache_clear(c->cache_dir);
  /* Preserve accounting generation and counters; pause policy until idle. */
  return clear(c);
 }
 int ok=tick_policy(c);
 nf_runtime_tx_leave(&held);
 return ok;
}
/* The final counter read must not overlap journal recovery or receipt
 * release. Already buffered, previously validated samples may still be
 * flushed when no new sample is safe. Never block waiting for the writer.
 * Wait outside the lease, then acquire it immediately before readback. */
static int final_accounting(service *c,int denied){
 int ok=denied;
 if(!c->db)return ok;
 if(denied&&c->accounting_ready){
  struct timespec pause={1,100000000};
  int wait_rc;
  do{wait_rc=nanosleep(&pause,&pause);}while(wait_rc&&errno==EINTR);
  int held=-1,rc=wait_rc?-1:nf_runtime_tx_enter(c->state_dir,&held);
  if(rc<0)ok=0;
  else if(rc==1){
   /* Reestablish deny under the lease: guard might have been reloaded
    * during the wait. Do not collect unknown inventory or a failed guard. */
   nf_installed current[MAX_CUSTOMERS];size_t n=0;
   int safe=guard(NULL)&&read_inventory(c->db,current,&n)&&n==c->n;
   for(size_t i=0;safe&&i<n;i++)
    safe=current[i].id==c->inv[i].id&&current[i].up_kbps==c->inv[i].up_kbps&&current[i].down_kbps==c->inv[i].down_kbps;
#ifdef NF_RUNTIME_FW4_READBACK
   if(safe&&NF_FW4_GATE)safe=runtime_guards_ok(c->json,runtime_wan(c));
#endif
   if(!safe||!counters(c,time(NULL),mono(NULL)))ok=0;
  }
  nf_runtime_tx_leave(&held);
 }
 /* Flush even after a refused or failed final read; preserve validated
  * buffered deltas, without manufacturing a fresh counter generation. */
 if(!nf_buffer_flush(&c->buffer,c->db))ok=0;
 nf_cache_clear(c->cache_dir);
 return ok;
}
/* Read-only readiness probe; never publishes policy, opens guards, touches
 * SQLite, or logs daemon responses. Keep the same command execution limit. */
static int nds_ready(void){
 if(!NF_NDS_ENABLED)return 0;
 char *json=malloc(CAP+1);
 if(!json)return 0;
 nf_nds_observed clients[NF_NDS_MAX_CLIENTS];size_t n=0;
 int ok=execute(NDS_JSON,NULL,json,CAP+1)&&nf_nds_parse(json,strlen(json),NF_GATEWAY,clients,NF_NDS_MAX_CLIENTS,&n);
 free(json);return ok;
}
int main(int argc,char **argv){if(geteuid()!=0||argc!=2)return 2;umask(077);if(!strcmp(argv[1],"--guard"))return guard(NULL)?0:1;if(!strcmp(argv[1],"--nds-capable"))return NF_NDS_ENABLED?0:1;if(!strcmp(argv[1],"--nds-ready"))return nds_ready()?0:1;if(strcmp(argv[1],"--run"))return 2;
 int dir=open(NF_STATE_DIR,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);struct stat st;if(dir<0||fstat(dir,&st)||st.st_uid||st.st_mode&077)return 1;int lock=openat(dir,"runtime.lock",O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);if(lock<0||fstat(lock,&st)||!S_ISREG(st.st_mode)||st.st_uid||st.st_mode&077||flock(lock,LOCK_EX|LOCK_NB))return 1;
 if(!guard(NULL))return 1;
 if(fstatat(dir,"netflow.sqlite",&st,AT_SYMLINK_NOFOLLOW)||!S_ISREG(st.st_mode)||st.st_uid||st.st_mode&077)return 1;
 /* Wait without consuming procd respawn budget while the cooperating
  * watcher is busy or not ready. No layout/counter/DB reset while waiting.
  * Unsafe paths are errors, not an infinite retry. TERM remains responsive. */
 signal(SIGTERM,stop);signal(SIGINT,stop);
 int tx_lease=-1,tx_status=-1;
 while(!stopping&&(tx_status=nf_runtime_tx_enter(dir,&tx_lease))==0){
  if(!waitms(1000,NULL)){close(lock);close(dir);return 1;}
 }
 if(stopping){nf_runtime_tx_leave(&tx_lease);close(lock);close(dir);return 0;}
 if(tx_status!=1){close(lock);close(dir);return 1;}
 /* A missing fw4 gate must not permit any startup or counter reset. */
 if(NF_FW4_GATE){
#ifdef NF_RUNTIME_FW4_READBACK
  char *gate=malloc(262145);int checked=gate&&runtime_fw4_ok(gate);free(gate);
  if(!checked){nf_runtime_tx_leave(&tx_lease);close(lock);close(dir);return 1;}
#else
  char gate[8192];if(!execute(GATE,NULL,gate,sizeof gate)){nf_runtime_tx_leave(&tx_lease);close(lock);close(dir);return 1;}
#endif
 }
 service *c=calloc(1,sizeof *c);if(!c){nf_runtime_tx_leave(&tx_lease);close(lock);close(dir);return 1;}c->state_dir=dir;c->cache_dir=nf_cache_dir(NF_CACHE_DIR,1);nf_cache_clear(c->cache_dir);c->json=malloc(CAP+1);int ok=0;sqlite3_stmt *s=NULL;
#ifdef NF_RUNTIME_WIRED_UPLINK
 if(!c->json||(c->managed=nf_runtime_tx_enabled(dir))<0||
    (c->managed&&(!runtime_profile(c,&c->uplink)||!runtime_uplink_ok(c)||!runtime_nds_sample(c,0))))goto done;
#endif
 if(!c->json||sqlite3_open_v2(NF_STATE_DIR "/netflow.sqlite",&c->db,SQLITE_OPEN_READWRITE,NULL)!=SQLITE_OK)goto done;
 sqlite3_busy_timeout(c->db,500);if(sqlite3_prepare_v2(c->db,"PRAGMA user_version",-1,&s,NULL)!=SQLITE_OK||sqlite3_step(s)!=SQLITE_ROW||sqlite3_column_int(s,0)!=5)goto done;
 sqlite3_finalize(s);s=NULL;if(!read_inventory(c->db,c->inv,&c->n)||!generation(c)||!layout(c))goto done;
#ifdef NF_RUNTIME_FW4_READBACK
 if(NF_FW4_GATE&&!runtime_guards_ok(c->json,runtime_wan(c)))goto done;
#endif
 c->buffer=(nf_usage_buffer){.latest=c->latest,.count=c->n};if(!nf_accounting_read(c->db,&c->cadence)||!counters(c,time(NULL),mono(NULL)))goto done;c->accounting_ready=1;nf_runtime_tx_leave(&tx_lease);
 if(!waitms(1100,NULL))goto done;
 nf_service_ops ops={tick,clear,mono,waitms,stopped,c};ok=nf_service_run(&ops);
 done:sqlite3_finalize(s);nf_runtime_tx_leave(&tx_lease);int denied=guard(NULL);if(!denied)ok=0;if(c->db){if(!final_accounting(c,denied))ok=0;sqlite3_close(c->db);}nf_cache_clear(c->cache_dir);if(c->cache_dir>=0)close(c->cache_dir);free(c->json);free(c);close(lock);close(dir);return ok?0:1;
}
