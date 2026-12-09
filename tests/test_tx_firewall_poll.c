/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "tx_firewall_poll.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static const char *names[]={"network","wireless","firewall","dhcp","opennds"};
static const char id[]="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const char owner[]="fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
static int64_t instant=0;
static int64_t clock_s(void){return instant;}
typedef struct {int j,l,closed,fail,calls,reloads,reload_fail,drift_after,health_fail,healths,audits,opens;} state;
static int close_guard(void *v){
 state *s=v;s->calls++;if(s->fail)return 0;s->closed=1;instant=30;return 1;
}
static void put(int d,const char *n,const char *v);
static int reload(void *v){
 state *s=v;assert(s->closed&&nf_live_prior_matches(s->j,s->l));s->reloads++;
 if(s->drift_after)put(s->l,"wireless","drift-after");
 return !s->reload_fail;
}
static int health(void *v){
 state *s=v;assert(s->closed);s->healths++;return !s->health_fail;
}
static int audit(void *v){
 state *s=v;assert(s->closed&&s->healths);
 char id[65];int result=nf_live_receipt(s->j,id);
 assert(result==2&&nf_live_firewall_receipt_matches(s->j,s->l,result));
 s->audits++;return nf_live_receipt_ack(s->j,id,result);
}
static int open_guard(void *v){
 state *s=v;char id[65];assert(s->closed&&nf_live_receipt(s->j,id)==0);
 s->opens++;s->closed=0;return 1;
}
static int begin_reload(void *v){(void)v;return 1;}
static void put(int d,const char *n,const char *v){
 int f=openat(d,n,O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW,0600);
 assert(f>=0&&write(f,v,strlen(v))==(ssize_t)strlen(v)&&!close(f));
}
int main(void){
 umask(077);
 char j[]="/tmp/nf-poll-j-XXXXXX",l[]="/tmp/nf-poll-l-XXXXXX",n[]="/tmp/nf-poll-n-XXXXXX";
 assert(mkdtemp(j)&&mkdtemp(l)&&mkdtemp(n));
 int jd=open(j,O_RDONLY|O_DIRECTORY),ld=open(l,O_RDONLY|O_DIRECTORY),nd=open(n,O_RDONLY|O_DIRECTORY);
 assert(jd>=0&&ld>=0&&nd>=0);
 for(unsigned k=0;k<5;k++){put(ld,names[k],"prior");put(nd,names[k],k==2?"next":"prior");}
 state f={.j=jd,.l=ld,.fail=1};char receipt[65];unsigned scope;
 assert(nf_live_begin_owned(jd,ld,nd,20,id,owner,begin_reload,NULL));
 instant=19;
 assert(nf_tx_firewall_poll(jd,ld,1,clock_s,close_guard,reload,&f)==-1);
 assert(f.calls==1&&!f.reloads&&nf_live_next_matches(jd,ld)&&nf_live_pending_scope(jd,&scope)&&scope==NF_CHANGE_FIREWALL);
 f.fail=0;
 /* Neither unrelated active drift nor an unrecognized firewall version
  * authorizes restoring a pending transaction. */
 put(ld,"wireless","external");
 assert(nf_tx_firewall_poll(jd,ld,1,clock_s,close_guard,reload,&f)==-1);
 assert(f.calls==2&&!f.reloads&&nf_live_pending_scope(jd,&scope));
 put(ld,"wireless","prior");put(ld,"firewall","unknown");
 assert(nf_tx_firewall_poll(jd,ld,1,clock_s,close_guard,reload,&f)==-1);
 assert(f.calls==3&&!f.reloads&&nf_live_pending_scope(jd,&scope));
 put(ld,"firewall","next");
 struct stat before[5],after;
 for(unsigned k=0;k<5;k++)assert(!fstatat(ld,names[k],&before[k],AT_SYMLINK_NOFOLLOW));
 f.reload_fail=1;instant=19;
 assert(nf_tx_firewall_poll(jd,ld,1,clock_s,close_guard,reload,&f)==-1);
 assert(f.calls==4&&f.reloads==1&&nf_live_prior_matches(jd,ld)&&nf_live_receipt(jd,receipt)==0);
 for(unsigned k=0;k<5;k++)if(k!=2){
  assert(!fstatat(ld,names[k],&after,AT_SYMLINK_NOFOLLOW));
  assert(after.st_ino==before[k].st_ino&&after.st_dev==before[k].st_dev);
 }
 /* Startup-style independent recovery from already restored bytes. */
 f.reload_fail=0;f.drift_after=1;
 assert(!nf_live_firewall_recover(jd,ld,reload,&f));
 assert(f.reloads==2&&nf_live_pending_scope(jd,&scope)&&nf_live_receipt(jd,receipt)==0);
 put(ld,"wireless","prior");f.drift_after=0;
 assert(nf_live_firewall_recover(jd,ld,reload,&f));
 assert(f.reloads==3&&nf_live_receipt(jd,receipt)==2&&!strcmp(receipt,id));
 assert(nf_live_firewall_receipt_matches(jd,ld,2)&&!nf_live_firewall_receipt_matches(jd,ld,1));
 f.fail=1;
 assert(!nf_tx_firewall_finish(jd,ld,close_guard,health,audit,open_guard,&f));
 assert(!f.healths&&!f.audits&&!f.opens&&nf_live_receipt(jd,receipt)==2);
 f.fail=0;put(ld,"firewall","unknown");
 assert(!nf_tx_firewall_finish(jd,ld,close_guard,health,audit,open_guard,&f));
 assert(!f.healths&&!f.audits&&!f.opens&&nf_live_receipt(jd,receipt)==2);
 put(ld,"firewall","prior");f.health_fail=1;
 assert(!nf_tx_firewall_finish(jd,ld,close_guard,health,audit,open_guard,&f));
 assert(f.healths==1&&!f.audits&&!f.opens&&nf_live_receipt(jd,receipt)==2);
 f.health_fail=0;
 assert(nf_tx_firewall_finish(jd,ld,close_guard,health,audit,open_guard,&f));
 assert(f.healths==2&&f.audits==1&&f.opens==1&&!f.closed&&nf_live_receipt(jd,receipt)==0);
 int calls=f.calls;
 assert(nf_tx_firewall_poll(jd,ld,0,clock_s,close_guard,reload,&f)==0&&f.calls==calls);
 put(nd,"network","other");
 assert(nf_live_begin_owned(jd,ld,nd,40,id,owner,begin_reload,NULL));
 f.closed=0;
 assert(nf_tx_firewall_poll(jd,ld,1,clock_s,close_guard,reload,&f)==-1);
 assert(f.closed&&f.reloads==3&&nf_live_next_matches(jd,ld)&&nf_live_pending_scope(jd,&scope)&&scope!=NF_CHANGE_FIREWALL);
 /* Disposable fixture cleanup; not an authorized runtime topology restore. */
 assert(nf_live_recover(jd,ld,reload,&f)&&nf_live_receipt(jd,receipt)==2&&nf_live_receipt_ack(jd,id,2));
 for(unsigned k=0;k<5;k++){
  char b[32];snprintf(b,sizeof b,"prior.%s",names[k]);assert(!unlinkat(jd,b,0));
  snprintf(b,sizeof b,"next.%s",names[k]);assert(!unlinkat(jd,b,0));
  assert(!unlinkat(ld,names[k],0)&&!unlinkat(nd,names[k],0));
 }
 close(ld);close(nd);close(jd);assert(!rmdir(l)&&!rmdir(n)&&!rmdir(j));
 puts("PASS: owned journal receipt, guard failure and deadline crossing, exact active snapshot binding, unrelated inode preservation, reload/drift retry and topology scope rejection");
 puts("PASS: terminal guard close, exact snapshot and health before audit acknowledgement and guard open; failure preserves receipt");
 return 0;
}
