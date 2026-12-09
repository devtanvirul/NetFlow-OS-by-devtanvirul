/* Recovery-only candidate; begin/confirm compiled only into disposable lab. */
#define _GNU_SOURCE
#include "config_journal.h"
#include "receipt_audit.h"
#include "tx_firewall_poll.h"
#ifndef NF_NATIVE_UCI_LAB
#include "runtime_tx_gate.h"
#endif
#ifdef NF_NATIVE_UCI_LAB
#include "stage_writer.h"
#include "stage_audit.h"
#endif
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <sys/prctl.h>
#include <stdlib.h>
#include <sqlite3.h>
static int private_file(int d,const char *name){
 struct stat s;
 return !fstatat(d,name,&s,AT_SYMLINK_NOFOLLOW)&&S_ISREG(s.st_mode)&&
        s.st_uid==0&&s.st_nlink==1&&(s.st_mode&0777)==0600;
}
static int private_dir(int d){
 struct stat s;
 return !fstat(d,&s)&&S_ISDIR(s.st_mode)&&s.st_uid==0&&(s.st_mode&0777)==0700;
}
static int pending(int j){
 struct stat s;
 if(!fstatat(j,"live.pending",&s,AT_SYMLINK_NOFOLLOW))return 1;
 return errno==ENOENT?0:-1;
}
static int reconcile_receipt_checked(int state,int j,nf_reload_fn before_ack,void *ctx){
 char id[65];int result=nf_live_receipt(j,id);
 if(result==0)return 1;
 if(result<0||!private_file(state,"netflow.sqlite"))return 0;
 sqlite3 *db=NULL;int ok=0;
 if(sqlite3_open_v2("/etc/netflow/netflow.sqlite",&db,SQLITE_OPEN_READWRITE|SQLITE_OPEN_NOFOLLOW,NULL)==SQLITE_OK)
  ok=nf_receipt_audit_reconcile_checked(db,j,time(NULL),0,before_ack,ctx);
 if(db)sqlite3_close(db);
 return ok;
}
#ifdef NF_NATIVE_UCI_LAB
static int reconcile_receipt(int state,int j){return reconcile_receipt_checked(state,j,NULL,NULL);}
#endif
static int64_t now(void){struct timespec t;return clock_gettime(CLOCK_MONOTONIC,&t)?-1:t.tv_sec;}
static int run_fixed_arg(const char *verb,const char *stage){
 (void)stage;
 int64_t start=now();if(start<0)return 0;
 pid_t parent=getpid(),pid=fork();if(pid<0)return 0;
 if(!pid){
  if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent||setpgid(0,0)||clearenv()||
     setenv("PATH","/usr/sbin:/usr/bin:/sbin:/bin",1)||setenv("LC_ALL","C",1))_exit(127);
  if(!strcmp(verb,"reload"))execl("/sbin/fw4","fw4","reload",(char*)0);
#ifdef NF_NATIVE_UCI_LAB
  else if(!strcmp(verb,"check"))execl("/usr/sbin/nft","nft","list","set","inet","fw4","nf_alive",(char*)0);
#else
  else if(!strcmp(verb,"clear-heartbeat"))
   execl("/usr/sbin/nft","nft","flush","set","inet","fw4","nf_alive",(char*)0);
  else if(!strcmp(verb,"check")||!strcmp(verb,"guard-check"))
   execl("/usr/libexec/netflow-candidate/native-network-evidence","native-network-evidence",
         !strcmp(verb,"check")?"--recovery-health":"--recovery-guard",(char*)0);
#endif
#ifdef NF_NATIVE_UCI_LAB
  else if(!strcmp(verb,"validate-stage")&&stage){
   /* Read-only actual UCI parse of each fixed private file; use a new empty
    * private savedir, suppress secret-bearing output, never run UCI commit. */
   int null=open("/dev/null",O_RDWR);
   if(null<0||dup2(null,0)<0||dup2(null,1)<0||dup2(null,2)<0)_exit(127);
   if(null>2)close(null);
   execl("/bin/sh","sh","-c",
    "set -eu; umask 077; candidate=$1; d=$candidate/delta; "
    "for n in network wireless firewall dhcp opennds; do "
    "/sbin/uci -q -c \"$candidate\" -P \"$d\" show \"$n\" >/dev/null; done; "
    "for n in flow_offloading flow_offloading_hw; do "
    "[ \"$(/sbin/uci -q -c \"$candidate\" -P \"$d\" get firewall.@defaults[0].$n)\" = 0 ]; done; "
    "[ \"$(/sbin/uci -q -c \"$candidate\" -P \"$d\" get 'firewall.@defaults[0].auto_includes')\" = 1 ]",
    "sh",stage,(char*)0);
  }
#endif
  else if(!strcmp(verb,"close")||!strcmp(verb,"open")||!strcmp(verb,"open-release")||!strcmp(verb,"closed"))
   execl("/bin/sh","sh","/usr/share/netflow-candidate/integration/netflow-tx-guard.sh",verb,(char*)0);
  _exit(127);
 }
 /* Stock BusyBox has no timeout applet. Own the child process group and
  * enforce a native monotonic bound without adding runtime dependencies. */
 if(setpgid(pid,pid)&&errno!=EACCES&&errno!=ESRCH){
  kill(pid,SIGKILL);while(waitpid(pid,NULL,0)<0&&errno==EINTR){}return 0;
 }
 int s;pid_t got;
 for(;;){
  got=waitpid(pid,&s,WNOHANG);
  if(got==pid)return WIFEXITED(s)&&WEXITSTATUS(s)==0;
  if(got<0&&errno!=EINTR)break;
  int64_t t=now();if(t<start||t-start>=10)break;
  struct timespec delay={0,100000000};nanosleep(&delay,NULL);
 }
 kill(-pid,SIGKILL);kill(pid,SIGKILL);
 while(waitpid(pid,NULL,0)<0&&errno==EINTR){}
 return 0;
}
static int run_fixed(const char *verb){return run_fixed_arg(verb,NULL);}
static int close_guard(void *unused){
 (void)unused;
#ifdef NF_NATIVE_UCI_LAB
 return run_fixed("close");
#else
 return run_fixed("close")&&run_fixed("guard-check");
#endif
}
typedef struct {int state,journal,active;} terminal_ctx;
static int terminal_health(void *unused){
 (void)unused;
#ifdef NF_NATIVE_UCI_LAB
 return run_fixed("check");
#else
 /* Caller owns exclusive journal lock. Actual L2/L3 guard must be
  * present before expiring runtime heartbeat, and rechecked with fw4. */
 return run_fixed("guard-check")&&run_fixed("clear-heartbeat")&&run_fixed("check");
#endif
}
#ifndef NF_NATIVE_UCI_LAB
static int terminal_before_ack(void *opaque){
 terminal_ctx *c=opaque;char id[65];
 int result=nf_live_receipt(c->journal,id);
 return result>0&&nf_live_firewall_receipt_matches(c->journal,c->active,result)&&
        terminal_health(c)&&nf_live_firewall_receipt_matches(c->journal,c->active,result);
}
#endif
static int terminal_audit(void *opaque){
 terminal_ctx *c=opaque;
#ifdef NF_NATIVE_UCI_LAB
 return reconcile_receipt(c->state,c->journal);
#else
 return reconcile_receipt_checked(c->state,c->journal,terminal_before_ack,c);
#endif
}
static int terminal_open(void *unused){(void)unused;return run_fixed("open");}
#ifndef NF_NATIVE_UCI_LAB
static int terminal_open_release(void *unused){(void)unused;return run_fixed("open-release");}
#endif
static int finish_guarded(int state,int j,int l){
 terminal_ctx c={state,j,l};
#ifdef NF_NATIVE_UCI_LAB
 return nf_tx_firewall_finish(j,l,close_guard,terminal_health,terminal_audit,terminal_open,&c);
#else
 return nf_tx_firewall_finish_durable(j,l,close_guard,terminal_health,terminal_audit,terminal_open,terminal_open_release,&c);
#endif
}
static int reload(void *unused){
 (void)unused;
#ifdef NF_NATIVE_UCI_LAB
 if(access("/etc/netflow/uci-journal/.fixture-reload-failure",F_OK)==0)return 0;
#endif
 #ifndef NF_NATIVE_UCI_LAB
 if(!run_fixed("guard-check"))return 0;
#endif
 return run_fixed("reload")&&terminal_health(NULL);
}
#ifdef NF_NATIVE_UCI_LAB
/* Hold the DB writer reservation from the final session check through the
 * filesystem decision. Logout/revocation and this operation serialize.
 * No audit reconciliation while held: that uses its own writer transaction.
 * Only lab HTTP calls use this; root-only recovery never depends on a session. */
typedef struct {int64_t checked,expires;unsigned publication_checks;int slow_apply;char actor[65];} session_lease;
static int session_current(void *ctx,int64_t deadline){
 session_lease *lease=ctx;
 int64_t wall=time(NULL),mono=now();
 return lease&&wall>=lease->checked&&wall<lease->expires&&mono>=0&&mono<deadline;
}
static sqlite3 *session_reserve(int state,const char *owner,session_lease *lease){
 if(!owner||strlen(owner)!=64||strspn(owner,"0123456789abcdef")!=64||
    !private_file(state,"netflow.sqlite"))return NULL;
 unsigned char digest[32];
 for(size_t i=0;i<32;i++){
  unsigned a=(unsigned char)owner[i*2],b=(unsigned char)owner[i*2+1];
  digest[i]=(unsigned char)(((a<='9'?a-'0':a-'a'+10)<<4)|(b<='9'?b-'0':b-'a'+10));
 }
 sqlite3 *db=NULL;sqlite3_stmt *s=NULL;int ok=0;
 if(sqlite3_open_v2("/etc/netflow/netflow.sqlite",&db,SQLITE_OPEN_READWRITE|SQLITE_OPEN_NOFOLLOW,NULL)!=SQLITE_OK)goto done;
 sqlite3_busy_timeout(db,500);
 if(sqlite3_exec(db,"BEGIN IMMEDIATE",NULL,NULL,NULL)!=SQLITE_OK)goto done;
 time_t wall=time(NULL);
 if(wall<1577836800)goto done;
 ok=sqlite3_prepare_v2(db,"SELECT expires_at,actor FROM admin_sessions WHERE digest=?1 AND role='admin' AND revoked=0 AND expires_at>?2",-1,&s,NULL)==SQLITE_OK&&
    sqlite3_bind_blob(s,1,digest,sizeof digest,SQLITE_TRANSIENT)==SQLITE_OK&&
    sqlite3_bind_int64(s,2,wall)==SQLITE_OK&&sqlite3_step(s)==SQLITE_ROW&&sqlite3_column_type(s,0)==SQLITE_INTEGER;
 if(ok){
  const unsigned char *actor=sqlite3_column_text(s,1);int n=sqlite3_column_bytes(s,1);
  ok=actor&&n>0&&n<=64&&strlen((const char*)actor)==(size_t)n;
  if(ok){lease->checked=wall;lease->expires=sqlite3_column_int64(s,0);memcpy(lease->actor,actor,(size_t)n+1);}
 }
 done:sqlite3_finalize(s);
 if(!ok){if(db)sqlite3_close(db);return NULL;}
 return db;
}
/* Lab-only delay at the pre-reload decision after five live writes.
 * Use a separate callback so neither recovery nor confirmation can delay. */
static int publication_current(void *ctx,int64_t deadline){
 session_lease *lease=ctx;
 if(++lease->publication_checks==12&&lease->slow_apply){
  struct timespec delay={4,0};
  if(nanosleep(&delay,NULL))return 0;
 }
 return session_current(ctx,deadline);
}
/* Only the root-private lab producer can stage. Each input is a fresh
 * owner-specific preparation directory created by the trusted fixture.
 * The generation ID is generated here, not chosen by HTTP or reused. */
static int fresh_generation(char out[65]){
 unsigned char b[32];size_t n=0;
 int fd=open("/dev/urandom",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0)return 0;
 while(n<sizeof b){ssize_t r=read(fd,b+n,sizeof b-n);if(r<0&&errno==EINTR)continue;if(r<=0)break;n+=(size_t)r;}
 close(fd);if(n!=sizeof b)return 0;
 for(size_t i=0;i<sizeof b;i++)snprintf(out+i*2,3,"%02x",(unsigned)b[i]);
 return 1;
}
static int stage_http(int state,int j,const char *owner,const char *prep){
 if(!nf_stage_hex(owner)||!nf_stage_hex(prep)||pending(j)!=0)return 0;
 int actual=open("/tmp/nf-stage-writers",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(actual<0)return 0;
 /* FD 9 belongs to the trusted producer and remains locked from preparation
  * through exec. Both locks are nonblocking, including the journal lock. */
 int parent=nf_stage_writer_adopt(actual,9);close(actual);
 if(parent<0)return 0;
 char name[130],generation[65];snprintf(name,sizeof name,"%s.%s",owner,prep);
 if(!nf_stage_writer_reap(parent,name)){close(parent);return 0;}
 int c=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 int locked=c>=0&&nf_stage_work_private(c)&&!flock(c,LOCK_EX|LOCK_NB);
 session_lease lease={0};int64_t t=now();
 sqlite3 *db=locked&&t>=0?session_reserve(state,owner,&lease):NULL;
 int ok=db&&fresh_generation(generation)&&session_current(&lease,t+20)&&
        nf_stage_generation_publish_bound(j,c,owner,generation)&&session_current(&lease,t+20);
 if(db&&!nf_stage_writer_remove(parent,name,c))ok=0;
 if(db)sqlite3_close(db);
 if(c>=0)close(c);
 close(parent);
 if(ok)puts(generation);
 return ok;
}
static int work_parent(void){
 if(mkdir("/tmp/nf-tx-work",0700)&&errno!=EEXIST)return -1;
 int fd=open("/tmp/nf-tx-work",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(fd>=0&&!nf_stage_work_private(fd)){close(fd);return -1;}
 return fd;
}
/* Check guard and firewall before commit; the caller samples monotonic
 * time again after these potentially blocking checks. */
static int confirm_health(void *unused){
 (void)unused;
 if(access("/etc/netflow/uci-journal/.fixture-confirm-failure",F_OK)==0)return 0;
 return run_fixed("closed")&&run_fixed("check");
}
#endif
int main(int argc,char **argv){
 if(geteuid()!=0||argc<2||argc>5)return 1;
 umask(077);
 int state=open("/etc/netflow",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(state<0||!private_dir(state)||!private_file(state,"release-enabled"))return 1;
#ifdef NF_NATIVE_UCI_LAB
 if(!private_file(state,".native-uci-lab"))return 1;
#else
 if(!private_file(state,"tx-recovery-enabled")||argc!=2)return 1;
#endif
 int j=openat(state,"uci-journal",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 int l=open("/etc/config",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(j<0||l<0||!private_dir(j))return 1;
 if(argc==2&&!strcmp(argv[1],"boot-guard")){
  /* Serialize guard lifecycle with publication, recovery and confirmation. */
  if(flock(j,LOCK_EX))return 1;
  return close_guard(NULL)?0:1;
 }
 if(argc==2&&!strcmp(argv[1],"watch")){
  int w=openat(j,"watch.lock",O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);
  if(w<0||!private_file(j,"watch.lock")||flock(w,LOCK_EX|LOCK_NB)||flock(j,LOCK_EX))return 1;
  int ready=0;
#ifndef NF_NATIVE_UCI_LAB
  int readiness=-1;
#endif
  for(;;){
   /* Retain watcher ownership and retry failed recovery; do not report
    * READY until startup recovery succeeds. Unlock between attempts. */
   int rc;
   int p=pending(j);
   if(!ready)rc=close_guard(NULL)&&p>=0&&
      nf_live_firewall_recover(j,l,reload,NULL)&&finish_guarded(state,j,l)?0:-1;
   else {
    rc=nf_tx_firewall_poll(j,l,p,now,close_guard,reload,NULL);
    if(rc<0)(void)run_fixed("close");
    else {
     char receipt_id[65];int receipt=nf_live_receipt(j,receipt_id);
     int release=0;
#ifndef NF_NATIVE_UCI_LAB
     release=nf_live_release_status(j,receipt_id);
#endif
     if(receipt<0||release<0){(void)run_fixed("close");ready=0;rc=-1;}
     else if((rc==1||receipt>0||release>0)&&!finish_guarded(state,j,l)){ready=0;rc=-1;}
    }
   }
#ifndef NF_NATIVE_UCI_LAB
   /* Publish under the writer lock only after the initial guarded recovery
    * and health path succeeded. Revoke before unlocking on any failure.
    * Process exit automatically releases the readiness lease. */
   if(rc<0){
    if(readiness>=0){close(readiness);readiness=-1;}
    ready=0;
   }else if(readiness<0){
    readiness=nf_runtime_ready_publish(j);
    if(readiness<0){(void)close_guard(NULL);ready=0;rc=-1;}
   }
#endif
   if(flock(j,LOCK_UN))return 1;
   if(rc<0){puts("RETRY");fflush(stdout);}
   else if(!ready){ready=1;puts("READY");fflush(stdout);}
   else if(rc==1){puts("RESTORED");fflush(stdout);}
   sleep(1);
   if(flock(j,LOCK_EX))return 1;
  }
 }
#ifdef NF_NATIVE_UCI_LAB
 if(flock(j,LOCK_EX|LOCK_NB))return 1;
 if(argc==4&&!strcmp(argv[1],"stage-http")){
  int ok=stage_http(state,j,argv[2],argv[3]);
  close(l);close(j);close(state);return ok?0:1;
 }
 /* Root-only lab producer; preparation is exclusively owned by the fixture.
  * Same journal lock as begin/confirm/watch. Never apply mutable input. */
 if(argc==2&&!strcmp(argv[1],"stage")){
  int c=openat(state,"uci-candidate",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  int ok=c>=0&&private_dir(c)&&pending(j)==0&&nf_stage_generation_publish(j,c);
  if(c>=0)close(c);
  close(l);close(j);close(state);return ok?0:1;
 }
 int ok=0;int64_t t=now();
 if(((argc==3&&!strcmp(argv[1],"begin"))||(argc==4&&!strcmp(argv[1],"begin-owned-fixture"))||(argc==5&&!strcmp(argv[1],"begin-http")))&&t>=0){
  int http=argc==5;
  int watcher_ok=1;
  if(http){
   /* The HTTP path must not publish with no independent watcher.
      The journal lock excludes recovery while we check watcher ownership. */
   int w=openat(j,"watch.lock",O_RDWR|O_NOFOLLOW|O_CLOEXEC);
   watcher_ok=0;
   if(w>=0&&private_file(j,"watch.lock")){
    if(flock(w,LOCK_EX|LOCK_NB)<0&&(errno==EWOULDBLOCK||errno==EAGAIN))watcher_ok=1;
   }
   if(w>=0)close(w);
  }
  /* Materialize only the committed generation in root-only volatile storage.
   * UCI parses the same copy consumed by the journal; no mutable fallback. */
  char stage_path[]="/tmp/nf-tx-work/work.XXXXXX";
  int snapshot=-1,created=0,workspace=-1,prepared=0;
  if(watcher_ok&&pending(j)==0&&reconcile_receipt(state,j)){
   workspace=work_parent();
   if(workspace>=0&&nf_stage_work_reap(workspace)&&mkdtemp(stage_path)){
    created=1;
    snapshot=openat(workspace,strrchr(stage_path,'/')+1,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    prepared=snapshot>=0&&nf_stage_work_private(snapshot)&&!mkdirat(snapshot,"delta",0700);
   }
  }
  if(prepared&&(http?nf_stage_generation_snapshot_bound(j,snapshot,argv[3],argv[4]):nf_stage_generation_snapshot(j,snapshot))&&nf_live_firewall_only(l,snapshot)&&run_fixed_arg("validate-stage",stage_path)){
   session_lease lease={0};
   sqlite3 *reservation=http?session_reserve(state,argv[3],&lease):NULL;
   lease.slow_apply=http&&private_file(j,".fixture-slow-apply");
   int closed=(!http||(reservation&&nf_stage_audit_verify(reservation,lease.actor,argv[2],argv[4])&&session_current(&lease,t+20)))&&run_fixed("close");
   if(closed&&(!http||session_current(&lease,t+20)))
    ok=http?nf_live_begin_owned_guarded(j,l,snapshot,t+20,argv[2],argv[3],reload,NULL,publication_current,&lease):
       argc==4?nf_live_begin_owned(j,l,snapshot,t+20,argv[2],argv[3],reload,NULL):nf_live_begin_bound(j,l,snapshot,t+20,argv[2],reload,NULL);
   /* A slow publication/reload cannot return an accepted expired session.
    * Keep the guard closed during restoration and terminal audit. */
   if(http&&ok&&!session_current(&lease,t+20)){
    ok=0;(void)nf_live_recover(j,l,reload,NULL);
   }
   if(reservation)sqlite3_close(reservation);
   if(http&&closed&&!ok&&pending(j)==0&&reconcile_receipt(state,j)&&run_fixed("check"))
    (void)run_fixed("open");
  }
  if(snapshot>=0)close(snapshot);
  if(created)(void)nf_stage_work_remove(workspace,strrchr(stage_path,'/')+1);
  if(workspace>=0)close(workspace);
 }
 if(((argc==3&&!strcmp(argv[1],"confirm"))||(argc==4&&!strcmp(argv[1],"confirm-http")))&&nf_live_firewall_recovery_scope(j)&&confirm_health(NULL)){
  session_lease lease={0};
  sqlite3 *reservation=argc==4?session_reserve(state,argv[3],&lease):NULL;
  /* Take monotonic time AFTER health and DB checks. */
  t=now();
  /* HTTP can confirm its own journal or the legacy CLI fixture (lab only).
   * The legacy path cannot confirm an owned transaction. */
  if(argc==4&&reservation)
   ok=nf_live_confirm_guarded(j,l,t,argv[2],argv[3],reload,NULL,session_current,&lease)||
      nf_live_confirm_guarded(j,l,t,argv[2],NULL,reload,NULL,session_current,&lease);
  else if(argc==3)ok=nf_live_confirm_bound(j,l,t,1,argv[2],reload,NULL);
  if(reservation)sqlite3_close(reservation);
  ok=ok&&reconcile_receipt(state,j)&&run_fixed("check")&&run_fixed("open");
 }
 if(argc==2&&!strcmp(argv[1],"recover")){
  int p=pending(j);
  ok=run_fixed("close")&&p>=0&&(!p||nf_live_firewall_recovery_scope(j))&&
     nf_live_recover(j,l,reload,NULL)&&reconcile_receipt(state,j)&&run_fixed("check")&&run_fixed("open");
 }
 close(l);close(j);close(state);return ok?0:1;
#else
 return 1;
#endif
}
