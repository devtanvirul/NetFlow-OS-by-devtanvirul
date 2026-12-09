#define _GNU_SOURCE
#include "config_journal.h"
#include "stage_security.h"
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#define LIMIT 65536
static int private_dir(int d){struct stat s;return !fstat(d,&s)&&S_ISDIR(s.st_mode)&&s.st_uid==geteuid()&&!(s.st_mode&077);}
static int safe_read(int d,const char *name,char *out,size_t cap,size_t *len){int fd=openat(d,name,O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);if(fd<0)return errno==ENOENT?0:-1;struct stat s;int ok=!fstat(fd,&s)&&S_ISREG(s.st_mode)&&s.st_uid==geteuid()&&!(s.st_mode&077)&&s.st_nlink==1&&s.st_size>0&&(uint64_t)s.st_size<cap;size_t n=0;while(ok&&n<(size_t)s.st_size){ssize_t r=read(fd,out+n,(size_t)s.st_size-n);if(r<0&&errno==EINTR)continue;if(r<=0){ok=0;break;}n+=(size_t)r;}if(ok){char extra;ssize_t r;do{r=read(fd,&extra,1);}while(r<0&&errno==EINTR);struct stat end;ok=r==0&&!fstat(fd,&end)&&end.st_size==s.st_size&&end.st_mtim.tv_sec==s.st_mtim.tv_sec&&end.st_mtim.tv_nsec==s.st_mtim.tv_nsec&&end.st_ctim.tv_sec==s.st_ctim.tv_sec&&end.st_ctim.tv_nsec==s.st_ctim.tv_nsec;}close(fd);if(!ok)return -1;out[n]=0;*len=n;return 1;}
/* temp file created exclusively in the private directory. Pending marker is
 * durable before candidate replacement; recovery is idempotent. */
static int put(int d,const char *name,const void *buf,size_t n){char tmp[48];if(snprintf(tmp,sizeof tmp,".%s.tmp",name)<0)return 0;/* Serialized private directory: discard orphan temp after interrupted write. */if(unlinkat(d,tmp,0)&&errno!=ENOENT)return 0;int fd=openat(d,tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);if(fd<0)return 0;size_t pos=0;int ok=1;while(pos<n){ssize_t r=write(fd,(const char*)buf+pos,n-pos);if(r<0&&errno==EINTR)continue;if(r<=0){ok=0;break;}pos+=(size_t)r;}if(ok&&fsync(fd))ok=0;if(close(fd))ok=0;if(ok&&renameat(d,tmp,d,name))ok=0;if(ok&&fsync(d))ok=0;if(!ok)unlinkat(d,tmp,0);return ok;}
static int pending(int d,int64_t *deadline){char b[64],canonical[64];size_t n;int rc=safe_read(d,"pending",b,sizeof b,&n);if(rc!=1)return rc;int64_t v;if(sscanf(b,"%"SCNd64,&v)!=1||v<=0||snprintf(canonical,sizeof canonical,"%"PRId64"\n",v)!=(int)n||memcmp(b,canonical,n))return -1;*deadline=v;return 1;}
static int remove_pending(int d){return !unlinkat(d,"pending",0)&&!fsync(d);}
int nf_journal_recover(int d){if(!private_dir(d))return 0;int64_t deadline;int rc=pending(d,&deadline);if(rc==0)return 1;if(rc!=1)return 0;char *buf=malloc(LIMIT+1);if(!buf)return 0;size_t n;int ok=safe_read(d,"rollback.conf",buf,LIMIT+1,&n)==1&&put(d,"active.conf",buf,n)&&remove_pending(d);free(buf);return ok;}
int nf_journal_begin(int d,const void *candidate,size_t len,int64_t deadline){if(!private_dir(d)||!candidate||!len||len>LIMIT||deadline<=0)return 0;int64_t old;if(pending(d,&old)!=0)return 0;char *buf=malloc(LIMIT+1);if(!buf)return 0;size_t n;char b[64];int l=snprintf(b,sizeof b,"%"PRId64"\n",deadline);int ok=safe_read(d,"active.conf",buf,LIMIT+1,&n)==1&&put(d,"rollback.conf",buf,n)&&l>0&&put(d,"pending",b,(size_t)l)&&put(d,"active.conf",candidate,len);free(buf);if(!ok)nf_journal_recover(d);return ok;}
int nf_journal_confirm(int d,int64_t now,int verified){if(!private_dir(d))return 0;int64_t deadline;if(pending(d,&deadline)!=1)return 0;if(now<0||now>=deadline){nf_journal_recover(d);return 0;}return verified==1&&remove_pending(d);}
/* Private staged UCI files only. Never reload services here. All five files must
 * exist; a durable group marker survives partial replacement and restore. */
static const char *const names[]={"network","wireless","firewall","dhcp","opennds"};
static int multi_pending(int d,int64_t *deadline){char b[64],canonical[64];size_t n;int rc=safe_read(d,"multi.pending",b,sizeof b,&n);if(rc!=1)return rc;int64_t v;if(sscanf(b,"%"SCNd64,&v)!=1||v<=0||snprintf(canonical,sizeof canonical,"%"PRId64"\n",v)!=(int)n||memcmp(b,canonical,n))return -1;*deadline=v;return 1;}
static int multi_clear(int d){return !unlinkat(d,"multi.pending",0)&&!fsync(d);}
int nf_multi_recover(int d){
 if(!private_dir(d))return 0;
 int64_t deadline;int rc=multi_pending(d,&deadline);if(rc==0)return 1;if(rc!=1)return 0;
 char *buf=malloc(LIMIT+1);if(!buf)return 0;int ok=1;size_t n;char name[32];
 /* Validate all backups before overwriting any file. */
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++){snprintf(name,sizeof name,"saved.%s",names[i]);ok=safe_read(d,name,buf,LIMIT+1,&n)==1;}
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++){snprintf(name,sizeof name,"saved.%s",names[i]);ok=safe_read(d,name,buf,LIMIT+1,&n)==1&&put(d,names[i],buf,n);}
 free(buf);return ok&&multi_clear(d);
}
int nf_multi_begin(int d,const nf_config_blob files[NF_CONFIG_FILES],int64_t deadline){
 if(!private_dir(d)||!files||deadline<=0)return 0;
 int64_t old;if(multi_pending(d,&old)!=0)return 0;
 for(size_t i=0;i<NF_CONFIG_FILES;i++)if(!files[i].data||!files[i].len||files[i].len>LIMIT)return 0;
 char *buf=malloc(LIMIT+1);if(!buf)return 0;size_t n;char name[32],b[64];int ok=1;
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++){snprintf(name,sizeof name,"saved.%s",names[i]);ok=safe_read(d,names[i],buf,LIMIT+1,&n)==1&&put(d,name,buf,n);}
 int l=snprintf(b,sizeof b,"%"PRId64"\n",deadline);if(ok)ok=l>0&&put(d,"multi.pending",b,(size_t)l);
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++)ok=put(d,names[i],files[i].data,files[i].len);
 free(buf);if(!ok)nf_multi_recover(d);return ok;
}
int nf_multi_confirm(int d,int64_t now,int verified){if(!private_dir(d))return 0;int64_t deadline;if(multi_pending(d,&deadline)!=1)return 0;if(now<0||now>=deadline){nf_multi_recover(d);return 0;}return verified==1&&multi_clear(d);}

int nf_multi_poll(int d,int64_t now){
 if(!private_dir(d))return -1;
 int64_t deadline;int rc=multi_pending(d,&deadline);
 if(rc<0)return -1;
 if(rc==0)return 0;
 if(now>=0&&now<deadline)return 0;
 return nf_multi_recover(d)?1:-1;
}

/* Cross-directory application: all state lives in a private journal directory.
 * The caller owns serialization and provides a bounded reload/check callback.
 * No production caller is registered; use only in the isolated native lab.
 * Keep live.pending until restored files AND service reload have succeeded. */
static int live_dir(int d){
 struct stat s;
 return !fstat(d,&s)&&S_ISDIR(s.st_mode)&&s.st_uid==geteuid()&&!(s.st_mode&022);
}
static int valid_tx_id(const char *id){
 if(!id||strlen(id)!=NF_TX_ID_LEN)return 0;
 for(size_t i=0;i<NF_TX_ID_LEN;i++)if(!((id[i]>='0'&&id[i]<='9')||(id[i]>='a'&&id[i]<='f')))return 0;
 return 1;
}
static int live_read_marker(int d,const char *name,int64_t *deadline,char id[NF_TX_ID_LEN+1],char owner[NF_TX_ID_LEN+1]){
 char b[192],canonical[192],parsed[NF_TX_ID_LEN+1],bound[NF_TX_ID_LEN+1];size_t n;
 int rc=safe_read(d,name,b,sizeof b,&n);if(rc!=1)return rc;
 int64_t v;int fields=sscanf(b,"%"SCNd64" %64s %64s",&v,parsed,bound);
 if(fields<1||v<=0)return -1;
 int count;
 if(fields==3){
  if(!valid_tx_id(parsed)||!valid_tx_id(bound))return -1;
  count=snprintf(canonical,sizeof canonical,"%"PRId64" %s %s\n",v,parsed,bound);
 }else if(fields==2){
  if(!valid_tx_id(parsed))return -1;
  count=snprintf(canonical,sizeof canonical,"%"PRId64" %s\n",v,parsed);
 }else count=snprintf(canonical,sizeof canonical,"%"PRId64"\n",v);
 if(count!=(int)n||memcmp(b,canonical,n))return -1;
 if(id){if(fields>=2)memcpy(id,parsed,sizeof parsed);else id[0]=0;}
 if(owner){if(fields==3)memcpy(owner,bound,sizeof bound);else owner[0]=0;}
 *deadline=v;return 1;
}
static int live_pending_id(int d,int64_t *deadline,char id[NF_TX_ID_LEN+1],char owner[NF_TX_ID_LEN+1]){
 return live_read_marker(d,"live.pending",deadline,id,owner);
}
static int live_pending(int d,int64_t *deadline){return live_pending_id(d,deadline,NULL,NULL);}
/* One bounded terminal receipt. Atomic rename is the decision point:
 * a crash leaves either the rollback obligation or its terminal result.
 * No next transaction may overwrite an unacknowledged receipt. */
int nf_live_receipt(int d,char id[NF_TX_ID_LEN+1]){
 if(!private_dir(d)||!id)return -1;
 int64_t deadline;char a[65],b[65],owner[65];
 int x=live_read_marker(d,"live.confirmed",&deadline,a,owner);
 if(x<0||(x==1&&!valid_tx_id(owner)))return -1;
 int y=live_read_marker(d,"live.rolledback",&deadline,b,owner);
 if(y<0||(y==1&&!valid_tx_id(owner))||(x&&y))return -1;
 if(!x&&!y){id[0]=0;return 0;}
 if(live_pending(d,&deadline)!=0)return -1;
 /* A successful terminal rename followed by a failed directory sync can
  * leave a visible but not durable receipt. Never audit or acknowledge it
  * until this directory sync succeeds, including after a process restart.
  * Idle polls do not sync; only an actual terminal receipt needs this retry. */
 if(fsync(d))return -1;
 memcpy(id,x?a:b,65);return x?1:2;
}
int nf_live_receipt_ack(int d,const char *id,int outcome){
 char actual[65];
 if(!valid_tx_id(id)||(outcome!=1&&outcome!=2)||nf_live_receipt(d,actual)!=outcome||strcmp(id,actual))return 0;
 return !unlinkat(d,outcome==1?"live.confirmed":"live.rolledback",0)&&!fsync(d);
}
static int live_finish(int d,int confirmed){
 int64_t deadline;char id[65],owner[65];
 if(live_pending_id(d,&deadline,id,owner)!=1)return 0;
 if(!owner[0])return !unlinkat(d,"live.pending",0)&&!fsync(d);
 /* Check both receipt paths without following symlinks. */
 struct stat st;
 if(!fstatat(d,"live.confirmed",&st,AT_SYMLINK_NOFOLLOW)||errno!=ENOENT)return 0;
 if(!fstatat(d,"live.rolledback",&st,AT_SYMLINK_NOFOLLOW)||errno!=ENOENT)return 0;
 return !renameat(d,"live.pending",d,confirmed?"live.confirmed":"live.rolledback")&&!fsync(d);
}
static int live_distinct(int d,int l){
 struct stat a,b;
 return private_dir(d)&&live_dir(l)&&!fstat(d,&a)&&!fstat(l,&b)&&(a.st_dev!=b.st_dev||a.st_ino!=b.st_ino);
}
static int transfer(int from,const char *name,int to,const char *dest,char *buf){
 size_t n;return safe_read(from,name,buf,LIMIT+1,&n)==1&&put(to,dest,buf,n);
}
int nf_live_recover(int d,int l,nf_reload_fn reload,void *ctx){
 if(!live_distinct(d,l)||!reload)return 0;
 int64_t deadline;int rc=live_pending(d,&deadline);if(!rc)return 1;if(rc!=1)return 0;
 char *buf=malloc(LIMIT+1);if(!buf)return 0;size_t n;char name[32];int ok=1;
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++){snprintf(name,sizeof name,"prior.%s",names[i]);ok=safe_read(d,name,buf,LIMIT+1,&n)==1;}
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++){snprintf(name,sizeof name,"prior.%s",names[i]);ok=transfer(d,name,l,names[i],buf);}
 free(buf);
 return ok&&reload(ctx)&&live_finish(d,0);
}
static int live_begin(int d,int l,int c,int64_t deadline,const char *id,const char *owner,nf_reload_fn reload,void *ctx,nf_decision_fn decision,void *decision_ctx,nf_reload_fn recover,void *recover_ctx){
 if(!live_distinct(d,l)||!private_dir(c)||!live_distinct(c,l)||!reload||deadline<=0)return 0;
 struct stat a,b;if(fstat(d,&a)||fstat(c,&b)||(a.st_dev==b.st_dev&&a.st_ino==b.st_ino))return 0;
 int64_t old;char receipt[65];if(live_pending(d,&old)!=0||nf_live_receipt(d,receipt)!=0||
    nf_live_release_status(d,receipt)!=0)return 0;
 char *buf=malloc(LIMIT+1);if(!buf)return 0;
 char name[32],marker[192];int ok=1;
 /* Durable originals and exact candidate snapshots before the first live write. */
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++){
  if(decision&&!decision(decision_ctx,deadline)){ok=0;break;}
  snprintf(name,sizeof name,"prior.%s",names[i]);ok=transfer(l,names[i],d,name,buf);
  if(ok){snprintf(name,sizeof name,"next.%s",names[i]);ok=transfer(c,names[i],d,name,buf);}
 }
 int n=owner?snprintf(marker,sizeof marker,"%"PRId64" %s %s\n",deadline,id,owner):id?snprintf(marker,sizeof marker,"%"PRId64" %s\n",deadline,id):snprintf(marker,sizeof marker,"%"PRId64"\n",deadline);
 if(ok&&decision)ok=decision(decision_ctx,deadline);
 if(ok)ok=n>0&&put(d,"live.pending",marker,(size_t)n);
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++){
  if(decision&&!decision(decision_ctx,deadline)){ok=0;break;}
  snprintf(name,sizeof name,"next.%s",names[i]);ok=transfer(d,name,l,names[i],buf);
 }
 free(buf);
 if(ok&&decision)ok=decision(decision_ctx,deadline);
 if(ok)ok=reload(ctx);
 if(ok&&decision)ok=decision(decision_ctx,deadline);
 if(!ok){
  if(recover)(void)recover(recover_ctx);
  else (void)nf_live_recover(d,l,reload,ctx);
 }
 return ok;
}
int nf_live_begin(int d,int l,int c,int64_t deadline,nf_reload_fn reload,void *ctx){
 return live_begin(d,l,c,deadline,NULL,NULL,reload,ctx,NULL,NULL,NULL,NULL);
}
int nf_live_begin_bound(int d,int l,int c,int64_t deadline,const char *id,nf_reload_fn reload,void *ctx){
 return valid_tx_id(id)&&live_begin(d,l,c,deadline,id,NULL,reload,ctx,NULL,NULL,NULL,NULL);
}
int nf_live_begin_owned(int d,int l,int c,int64_t deadline,const char *id,const char *owner,nf_reload_fn reload,void *ctx){
 return valid_tx_id(id)&&valid_tx_id(owner)&&live_begin(d,l,c,deadline,id,owner,reload,ctx,NULL,NULL,NULL,NULL);
}
int nf_live_begin_owned_guarded(int d,int l,int c,int64_t deadline,const char *id,const char *owner,nf_reload_fn reload,void *ctx,nf_decision_fn decision,void *decision_ctx){
 return decision&&valid_tx_id(id)&&valid_tx_id(owner)&&live_begin(d,l,c,deadline,id,owner,reload,ctx,decision,decision_ctx,NULL,NULL);
}
int nf_live_begin_owned_guarded_recovery(int d,int l,int c,int64_t deadline,const char *id,const char *owner,nf_reload_fn reload,void *ctx,nf_decision_fn decision,void *decision_ctx,nf_reload_fn recover,void *recover_ctx){
 return decision&&recover&&valid_tx_id(id)&&valid_tx_id(owner)&&
   live_begin(d,l,c,deadline,id,owner,reload,ctx,decision,decision_ctx,recover,recover_ctx);
}
int nf_live_poll(int d,int l,int64_t now,nf_reload_fn reload,void *ctx){
 if(!live_distinct(d,l)||!reload)return -1;
 int64_t deadline;int rc=live_pending(d,&deadline);
 if(rc<=0)return rc;
 if(now>=0&&now<deadline)return 0;
 return nf_live_recover(d,l,reload,ctx)?1:-1;
}
static int live_confirm(int d,int l,int64_t now,int verified,const char *id,const char *owner,nf_reload_fn reload,void *ctx,nf_reload_fn healthy,void *health_ctx,nf_decision_fn decision,void *decision_ctx){
 if(!live_distinct(d,l)||!reload)return 0;
 int64_t deadline;char stored[NF_TX_ID_LEN+1],bound[NF_TX_ID_LEN+1];if(live_pending_id(d,&deadline,stored,bound)!=1)return 0;
 if(now<0||now>=deadline){nf_live_recover(d,l,reload,ctx);return 0;}
 if(verified!=1||strcmp(stored,id?id:"")||strcmp(bound,owner?owner:""))return 0;
 char *a=malloc(LIMIT+1),*b=malloc(LIMIT+1);int ok=a&&b;size_t na,nb;char name[32];
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++){
  snprintf(name,sizeof name,"next.%s",names[i]);
  ok=safe_read(d,name,a,LIMIT+1,&na)==1&&safe_read(l,names[i],b,LIMIT+1,&nb)==1&&na==nb&&!memcmp(a,b,na);
 }
 free(a);free(b);
 if(!ok){nf_live_recover(d,l,reload,ctx);return 0;}
 /* Never acknowledge a candidate with failing live health. Keep the durable
  * journal so independent timeout/restart recovery can restore it. */
 if(healthy&&!healthy(health_ctx))return 0;
 if(decision&&!decision(decision_ctx,deadline))return 0;
 return live_finish(d,1);
}
int nf_live_confirm(int d,int l,int64_t now,int verified,nf_reload_fn reload,void *ctx){
 return live_confirm(d,l,now,verified,NULL,NULL,reload,ctx,NULL,NULL,NULL,NULL);
}
int nf_live_confirm_bound(int d,int l,int64_t now,int verified,const char *id,nf_reload_fn reload,void *ctx){
 return valid_tx_id(id)&&live_confirm(d,l,now,verified,id,NULL,reload,ctx,NULL,NULL,NULL,NULL);
}

int nf_live_confirm_bound_checked(int d,int l,int64_t now,int verified,const char *id,nf_reload_fn reload,void *ctx,nf_reload_fn healthy,void *health_ctx){
 return healthy&&valid_tx_id(id)&&live_confirm(d,l,now,verified,id,NULL,reload,ctx,healthy,health_ctx,NULL,NULL);
}
int nf_live_confirm_owned(int d,int l,int64_t now,int verified,const char *id,const char *owner,nf_reload_fn reload,void *ctx){
 return valid_tx_id(id)&&valid_tx_id(owner)&&live_confirm(d,l,now,verified,id,owner,reload,ctx,NULL,NULL,NULL,NULL);
}

int nf_live_confirm_guarded(int d,int l,int64_t now,const char *id,const char *owner,nf_reload_fn reload,void *ctx,nf_decision_fn decision,void *decision_ctx){
 return decision&&valid_tx_id(id)&&(!owner||valid_tx_id(owner))&&
    live_confirm(d,l,now,1,id,owner,reload,ctx,NULL,NULL,decision,decision_ctx);
}

/* Copy the exact five staged inputs into a fresh caller-owned private
 * directory before parsing. No live writes and no secret output. The caller
 * must discard the destination on any failure and serialize publication. */
static int stage_stat(int d,const char *name,struct stat *s);
static int stage_same(const struct stat *a,const struct stat *b);
int nf_stage_snapshot(int source,int dest){
 struct stat a,b;
 if(!private_dir(source)||!private_dir(dest)||fstat(source,&a)||fstat(dest,&b)||
    (a.st_dev==b.st_dev&&a.st_ino==b.st_ino))return 0;
 struct stat before[NF_CONFIG_FILES],after;
 for(size_t i=0;i<NF_CONFIG_FILES;i++)if(!stage_stat(source,names[i],&before[i]))return 0;
 char *buf=malloc(LIMIT+1);if(!buf)return 0;
 int ok=1;size_t n;
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++){
  struct stat existing;
  if(!fstatat(dest,names[i],&existing,AT_SYMLINK_NOFOLLOW)||errno!=ENOENT){ok=0;break;}
  ok=safe_read(source,names[i],buf,LIMIT+1,&n)==1&&!memchr(buf,0,n)&&put(dest,names[i],buf,n);
 }
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++)
  ok=stage_stat(source,names[i],&after)&&stage_same(&before[i],&after);
 free(buf);return ok;
}
/* Firewall-only scope: reject unqualified topology changes. */
static int same_topology(int a,int b,int snapshots){
 char *x=malloc(LIMIT+1),*y=malloc(LIMIT+1);int ok=x&&y;
 size_t nx,ny;char p[32],q[32];
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++){
  if(!strcmp(names[i],"firewall"))continue;
  snprintf(p,sizeof p,"%s%s",snapshots?"prior.":"",names[i]);
  snprintf(q,sizeof q,"%s%s",snapshots?"next.":"",names[i]);
  ok=safe_read(a,p,x,LIMIT+1,&nx)==1&&safe_read(b,q,y,LIMIT+1,&ny)==1&&nx==ny&&!memcmp(x,y,nx);
 }
 free(x);free(y);return ok;
}
int nf_live_firewall_only(int active,int candidate){
 if(!live_dir(active)||!private_dir(candidate)||!same_topology(active,candidate,0))return 0;
 /* Validate all five staged files before any external parser or guard
  * mutation. Reject symlinks, hardlinks, oversize and embedded NULs. */
 char *buf=malloc(LIMIT+1);if(!buf)return 0;
 size_t n;int ok=1;
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++)
  ok=safe_read(candidate,names[i],buf,LIMIT+1,&n)==1&&!memchr(buf,0,n);
 free(buf);return ok;
}
int nf_live_firewall_recovery_scope(int journal){
 return private_dir(journal)&&same_topology(journal,journal,1);
}


/* One bounded, atomically replaced generation. The private journal's
 * existing flock is shared by the publisher, reader and transaction owner.
 * The caller must hold that lock from input preparation/publication (or
 * supply exclusively owned, finished inputs) through the requested operation.
 * Root can always bypass advisory locking: no untrusted writer is supported. */
#define STAGE_NAME "stage.generation"
#define STAGE_UNREADY "stage.unready"
#define STAGE_CAP (NF_STAGE_BOUND_HEADER+NF_CONFIG_FILES*(4+LIMIT))
static int stage_separate(int j,int d){
 struct stat a,b;
 return private_dir(j)&&private_dir(d)&&!fstat(j,&a)&&!fstat(d,&b)&&
        (a.st_dev!=b.st_dev||a.st_ino!=b.st_ino);
}
static int stage_stat(int d,const char *name,struct stat *s){
 return !fstatat(d,name,s,AT_SYMLINK_NOFOLLOW)&&S_ISREG(s->st_mode)&&
        s->st_uid==geteuid()&&!(s->st_mode&077)&&s->st_nlink==1&&
        s->st_size>0&&s->st_size<=LIMIT;
}
static int stage_same(const struct stat *a,const struct stat *b){
 return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_mode==b->st_mode&&
        a->st_uid==b->st_uid&&a->st_nlink==b->st_nlink&&a->st_size==b->st_size&&
        a->st_mtim.tv_sec==b->st_mtim.tv_sec&&a->st_mtim.tv_nsec==b->st_mtim.tv_nsec&&
        a->st_ctim.tv_sec==b->st_ctim.tv_sec&&a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
/* Compare all five exact owner-private files, detecting observed replacement
 * or mutation across the full read. No permission to bypass firewall-only
 * scope. The caller holds the journal lock and owns the candidate. */
static int change_scope(int a,int b,const char *left,const char *right,unsigned *mask){
 if(!mask)return 0;
 *mask=0;
 struct stat before[2][NF_CONFIG_FILES],after;
 char paths[2][NF_CONFIG_FILES][32];
 int dirs[2]={a,b};
 for(unsigned k=0;k<2;k++)for(size_t i=0;i<NF_CONFIG_FILES;i++){
  snprintf(paths[k][i],sizeof paths[k][i],"%s%s",
           k?right:left,names[i]);
  if(!stage_stat(dirs[k],paths[k][i],&before[k][i]))return 0;
 }
 char *x=malloc(LIMIT+1),*y=malloc(LIMIT+1);
 unsigned changed=0;
 int ok=x&&y;
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++){
  size_t nx,ny;
  ok=safe_read(a,paths[0][i],x,LIMIT+1,&nx)==1&&
     safe_read(b,paths[1][i],y,LIMIT+1,&ny)==1&&
     nx==(size_t)before[0][i].st_size&&ny==(size_t)before[1][i].st_size&&
     !memchr(x,0,nx)&&!memchr(y,0,ny);
  if(ok&&(nx!=ny||memcmp(x,y,nx)))changed|=1u<<i;
 }
 for(unsigned k=0;ok&&k<2;k++)for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++)
  ok=stage_stat(dirs[k],paths[k][i],&after)&&stage_same(&before[k][i],&after);
 free(x);free(y);
 if(ok)*mask=changed;
 return ok;
}
int nf_live_change_scope(int active,int candidate,unsigned *mask){
 if(!mask)return 0;
 *mask=0;
 return live_distinct(candidate,active)&&change_scope(active,candidate,"","",mask);
}
int nf_live_pending_scope(int journal,unsigned *mask){
 if(!mask)return 0;
 *mask=0;
 int64_t deadline;
 return private_dir(journal)&&live_pending(journal,&deadline)==1&&
        change_scope(journal,journal,"prior.","next.",mask);
}
int nf_live_prior_matches(int journal,int active){
 unsigned mask;
 int64_t deadline;
 return live_distinct(journal,active)&&live_pending(journal,&deadline)==1&&
        change_scope(journal,active,"prior.","",&mask)&&mask==0;
}
int nf_live_next_matches(int journal,int active){
 unsigned mask;
 int64_t deadline;
 return live_distinct(journal,active)&&live_pending(journal,&deadline)==1&&
        change_scope(journal,active,"next.","",&mask)&&mask==0;
}
int nf_live_owned_pending_matches(int journal,int active,int next,unsigned *scope){
 if(!scope)return 0;
 *scope=0;
 int64_t deadline;char id[65],owner[65];
 unsigned changed;
 struct stat st;
 if((next!=0&&next!=1)||!live_distinct(journal,active)||
    live_pending_id(journal,&deadline,id,owner)!=1||
    !valid_tx_id(id)||!valid_tx_id(owner)||
    !fstatat(journal,"live.confirmed",&st,AT_SYMLINK_NOFOLLOW)||errno!=ENOENT||
    !fstatat(journal,"live.rolledback",&st,AT_SYMLINK_NOFOLLOW)||errno!=ENOENT||
    !nf_live_pending_scope(journal,&changed)||!changed||
    !(next?nf_live_next_matches(journal,active):nf_live_prior_matches(journal,active)))return 0;
 *scope=changed;return 1;
}
/* Visit one fixed selected network snapshot while the owned marker,
 * both durable five-file snapshots and active files remain unchanged.
 * All writers must honor the caller's journal lock. No activation proof. */
static int pending_visit(int journal,int active,int next,nf_snapshot_visit_fn visit,nf_snapshot_pair_fn pair,void *ctx){
 if((!visit&&!pair)||(visit&&pair)||(next!=0&&next!=1))return 0;
 struct stat initial[16],last;
 char paths[16][32];
 int dirs[16];
 snprintf(paths[0],sizeof paths[0],"live.pending");dirs[0]=journal;
 for(unsigned k=0;k<3;k++)for(unsigned i=0;i<NF_CONFIG_FILES;i++){
  unsigned at=1+k*NF_CONFIG_FILES+i;
  snprintf(paths[at],sizeof paths[at],"%s%s",k==0?"prior.":k==1?"next.":"",names[i]);
  dirs[at]=k==2?active:journal;
 }
 for(unsigned i=0;i<16;i++)if(!stage_stat(dirs[i],paths[i],&initial[i]))return 0;
 unsigned scope=0,after=0;
 if(!nf_live_owned_pending_matches(journal,active,next,&scope)||scope!=NF_CHANGE_FIREWALL)return 0;
 char *buf=malloc(LIMIT+1);
 if(!buf)return 0;
 char *wireless=pair?malloc(LIMIT+1):NULL;
 size_t n=0,w=0;
 unsigned at=next?6:1;
 int ok=safe_read(journal,paths[at],buf,LIMIT+1,&n)==1&&
   n==(size_t)initial[at].st_size&&!memchr(buf,0,n);
 if(ok&&pair)ok=wireless&&safe_read(journal,paths[at+1],wireless,LIMIT+1,&w)==1&&
  w==(size_t)initial[at+1].st_size&&!memchr(wireless,0,w)&&pair(ctx,buf,n,wireless,w)==1;
 else if(ok)ok=visit(ctx,buf,n)==1;
 volatile char *wipe=buf;for(size_t i=0;i<LIMIT+1;i++)wipe[i]=0;
 if(wireless){wipe=wireless;for(size_t i=0;i<LIMIT+1;i++)wipe[i]=0;free(wireless);}
 free(buf);
 if(!nf_live_owned_pending_matches(journal,active,next,&after)||after!=scope)ok=0;
 for(unsigned i=0;i<16;i++)
  if(!stage_stat(dirs[i],paths[i],&last)||!stage_same(&initial[i],&last))ok=0;
 return ok;
}
int nf_live_owned_pending_visit(int journal,int active,int next,nf_snapshot_visit_fn visit,void *ctx){
 return pending_visit(journal,active,next,visit,NULL,ctx);
}
int nf_live_owned_pending_visit_pair(int journal,int active,int next,nf_snapshot_pair_fn pair,void *ctx){
 return pending_visit(journal,active,next,NULL,pair,ctx);
}
/* Installed firewall-only recovery: exact snapshot binding and no writes
 * to the four unrelated configuration files. Caller holds the writer lock
 * and has established the existing firewall forwarding guard. An unrelated
 * writer/drift is not authorization to overwrite its data. */
static int firewall_recovery_bound(int d,int l){
 unsigned scope;
 return live_distinct(d,l)&&nf_live_pending_scope(d,&scope)&&
        !(scope&~(unsigned)NF_CHANGE_FIREWALL)&&
        (nf_live_prior_matches(d,l)||nf_live_next_matches(d,l));
}
int nf_live_firewall_recover(int d,int l,nf_reload_fn reload,void *ctx){
 if(!live_distinct(d,l)||!reload)return 0;
 int64_t deadline;int rc=live_pending(d,&deadline);
 if(rc==0)return 1;
 char release[65];
 if(rc!=1||nf_live_release_status(d,release)!=0||!firewall_recovery_bound(d,l))return 0;
 if(!nf_live_prior_matches(d,l)){
  char *buf=malloc(LIMIT+1);if(!buf)return 0;
  int ok=transfer(d,"prior.firewall",l,"firewall",buf);
  volatile char *wipe=buf;for(size_t i=0;i<LIMIT+1;i++)wipe[i]=0;
  free(buf);if(!ok)return 0;
 }
 /* Retry directory durability even if a previous attempt already restored
  * the prior file but failed to sync or reload. Keep the pending marker on
  * any drift, reload failure or receipt failure. */
 return !fsync(l)&&nf_live_prior_matches(d,l)&&reload(ctx)&&
        nf_live_prior_matches(d,l)&&live_finish(d,0);
}
int nf_live_firewall_poll(int d,int l,int64_t now,nf_reload_fn reload,void *ctx){
 if(!live_distinct(d,l)||!reload)return -1;
 int64_t deadline;int rc=live_pending(d,&deadline);
 if(rc<=0)return rc;
 char release[65];
 if(nf_live_release_status(d,release)!=0||!firewall_recovery_bound(d,l))return -1;
 if(now>=0&&now<deadline)return 0;
 return nf_live_firewall_recover(d,l,reload,ctx)?1:-1;
}
/* Terminal receipt remains authoritative only for its exact saved
 * firewall-only snapshot. No pending marker, no changed topology and
 * no active drift. Caller holds exclusive journal lock. */
int nf_live_firewall_receipt_matches(int d,int l,int outcome){
 char id[NF_TX_ID_LEN+1];unsigned scope,active;
 return live_distinct(d,l)&&(outcome==1||outcome==2)&&
        nf_live_receipt(d,id)==outcome&&
        change_scope(d,d,"prior.","next.",&scope)&&!(scope&~(unsigned)NF_CHANGE_FIREWALL)&&
        change_scope(d,l,outcome==1?"next.":"prior.","",&active)&&active==0;
}
/* A separate durable release obligation survives receipt acknowledgement.
 * All callers hold the exclusive journal flock. A release marker is not
 * evidence of audit commit while its terminal receipt remains present.
 * The marker binds outcome/ID to the existing immutable prior/next files;
 * a new transaction cannot replace them until release completes. */
int nf_live_release_status(int d,char id[65]){
 if(!private_dir(d)||!id)return -1;
 id[0]=0;char buf[80],canonical[80],actual[65];size_t n=0;int outcome=0;
 int rc=safe_read(d,"live.release",buf,sizeof buf,&n);
 if(rc<=0)return rc;
 if(sscanf(buf,"%d %64s",&outcome,id)!=2||(outcome!=1&&outcome!=2)||!valid_tx_id(id)||
    snprintf(canonical,sizeof canonical,"%d %s\n",outcome,id)!=(int)n||memcmp(buf,canonical,n))return -1;
 int64_t deadline;
 if(live_pending(d,&deadline)!=0)return -1;
 int receipt=nf_live_receipt(d,actual);
 if(receipt<0||(receipt&&(receipt!=outcome||strcmp(id,actual)))||fsync(d))return -1;
 return outcome;
}
int nf_live_release_prepare(int d,int l,int outcome,const char *id){
 char actual[65],stored[65],buf[80];int rc=nf_live_release_status(d,stored);
 if(!valid_tx_id(id)||nf_live_receipt(d,actual)!=outcome||strcmp(id,actual)||
    !nf_live_firewall_receipt_matches(d,l,outcome)||rc<0)return 0;
 if(rc)return rc==outcome&&!strcmp(stored,id);
 int n=snprintf(buf,sizeof buf,"%d %s\n",outcome,id);
 return n>0&&(size_t)n<sizeof buf&&put(d,"live.release",buf,(size_t)n);
}
int nf_live_release_matches(int d,int l,int outcome,const char *id){
 char actual[65];unsigned scope,active;
 return valid_tx_id(id)&&(outcome==1||outcome==2)&&live_distinct(d,l)&&
    nf_live_release_status(d,actual)==outcome&&!strcmp(id,actual)&&
    change_scope(d,d,"prior.","next.",&scope)&&!(scope&~(unsigned)NF_CHANGE_FIREWALL)&&
    change_scope(d,l,outcome==1?"next.":"prior.","",&active)&&active==0;
}
int nf_live_release_clear(int d,int l,int outcome,const char *id){
 char actual[65];
 return nf_live_receipt(d,actual)==0&&nf_live_release_matches(d,l,outcome,id)&&
    !unlinkat(d,"live.release",0)&&!fsync(d);
}
/* Explicit owned confirmation with independent guarded recovery. Unlike
 * legacy entry points, reject a mismatched owner before invoking recovery.
 * All callbacks and file reads run under the caller's exclusive lock. */
int nf_live_confirm_owned_review(int d,int l,int64_t now,const char *id,const char *owner,nf_decision_fn decision,void *decision_ctx,nf_reload_fn healthy,void *health_ctx,nf_reload_fn recover,void *recover_ctx){
 if(!live_distinct(d,l)||!valid_tx_id(id)||!valid_tx_id(owner)||!decision||!healthy||!recover)return 0;
 int64_t deadline;char stored[65],bound[65],receipt[65];
 if(live_pending_id(d,&deadline,stored,bound)!=1||strcmp(stored,id)||strcmp(bound,owner)||
    nf_live_receipt(d,receipt)!=0)return 0;
 if(now<0||now>=deadline){(void)recover(recover_ctx);return 0;}
 if(decision(decision_ctx,deadline)!=1)return 0;
 if(!nf_live_next_matches(d,l)){(void)recover(recover_ctx);return 0;}
 if(healthy(health_ctx)!=1)return 0;
 if(!nf_live_next_matches(d,l)){(void)recover(recover_ctx);return 0;}
 if(decision(decision_ctx,deadline)!=1)return 0;
 return live_finish(d,1);
}
int nf_stage_generation_cleanup(int j){
 if(!private_dir(j))return 0;
 if(unlinkat(j,"." STAGE_NAME ".tmp",0))return errno==ENOENT;
 return !fsync(j);
}
static int generation_publish(int j,int source,const char *owner,const char *generation){
 if(!stage_separate(j,source)||!nf_stage_generation_cleanup(j))return 0;
 struct stat before[NF_CONFIG_FILES],after;
 for(size_t i=0;i<NF_CONFIG_FILES;i++)if(!stage_stat(source,names[i],&before[i]))return 0;
 char *buf=malloc(STAGE_CAP+1);if(!buf)return 0;
 size_t off=nf_stage_header_write(buf,owner,generation),n;int ok=off!=0;
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++){
  ok=safe_read(source,names[i],buf+off+4,LIMIT+1,&n)==1&&
     n==(size_t)before[i].st_size&&!memchr(buf+off+4,0,n);
  if(ok){for(unsigned k=0;k<4;k++)buf[off+k]=(char)(n>>(8*k));off+=4+n;}
 }
 /* Detect observed mutation or replacement across the entire import, not
  * merely within each read. An already partially prepared input is outside
  * the contract: the publisher must own or serialize the preparation. */
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++)
  ok=stage_stat(source,names[i],&after)&&stage_same(&before[i],&after);
 /* Before replacing a bound frame, durably invalidate selection. If the
  * rename or directory sync is ambiguous, neither ID is usable until an
  * explicitly new publication completes. Never infer success from a frame. */
 if(ok&&owner)ok=put(j,STAGE_UNREADY,"1",1);
 if(ok)ok=put(j,STAGE_NAME,buf,off);
 if(ok){
  if(!unlinkat(j,STAGE_UNREADY,0))ok=!fsync(j);
  else ok=errno==ENOENT;
 }
 free(buf);return ok;
}
int nf_stage_generation_publish(int j,int source){return generation_publish(j,source,NULL,NULL);}
int nf_stage_generation_publish_bound(int j,int source,const char *owner,const char *generation){
 return nf_stage_hex(owner)&&nf_stage_hex(generation)&&generation_publish(j,source,owner,generation);
}
static int generation_snapshot(int j,int dest,const char *owner,const char *generation){
 if(!stage_separate(j,dest)||!nf_stage_generation_cleanup(j))return 0;
 struct stat marker;
 if(!fstatat(j,STAGE_UNREADY,&marker,AT_SYMLINK_NOFOLLOW)||errno!=ENOENT)return 0;
 char *buf=malloc(STAGE_CAP+1);if(!buf)return 0;
 size_t n=0,off=0,starts[NF_CONFIG_FILES],sizes[NF_CONFIG_FILES];
 int ok=safe_read(j,STAGE_NAME,buf,STAGE_CAP+1,&n)==1&&(off=nf_stage_header_match(buf,n,owner,generation))!=0;
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++){
  struct stat st;
  if(n-off<4||!fstatat(dest,names[i],&st,AT_SYMLINK_NOFOLLOW)||errno!=ENOENT){ok=0;break;}
  size_t len=0;for(unsigned k=0;k<4;k++)len|=(size_t)(unsigned char)buf[off+k]<<(8*k);
  off+=4;
  if(!len||len>LIMIT||len>n-off||memchr(buf+off,0,len)){ok=0;break;}
  starts[i]=off;sizes[i]=len;off+=len;
 }
 if(ok)ok=off==n;
 /* Validate the complete frame before any destination write. Caller discards
  * the private destination after failure, as with the legacy snapshot. */
 for(size_t i=0;ok&&i<NF_CONFIG_FILES;i++)ok=put(dest,names[i],buf+starts[i],sizes[i]);
 free(buf);return ok;
}
int nf_stage_generation_snapshot(int j,int dest){return generation_snapshot(j,dest,NULL,NULL);}
int nf_stage_generation_snapshot_bound(int j,int dest,const char *owner,const char *generation){
 return nf_stage_hex(owner)&&nf_stage_hex(generation)&&generation_snapshot(j,dest,owner,generation);
}
