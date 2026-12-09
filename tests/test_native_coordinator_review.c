/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "native_coordinator_review.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
static const char *names[]={"network","wireless","firewall","dhcp","opennds"};
static const char id[]="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const char owner[]="fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
static int64_t ms(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;}
static void put(int d,const char *n,const char *v){
 int f=openat(d,n,O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW,0600);
 assert(f>=0&&write(f,v,strlen(v))==(ssize_t)strlen(v)&&!close(f));
}
typedef struct {int j,l,deny,fail_next,fail_prior,mgmt_fail;unsigned applied,restored,decisions,management;int64_t apply_end,restore_end;} state;
static int proof(void *v,nf_health_proof p,pid_t pid,int64_t end,uint64_t *g){
 (void)v;(void)p;(void)pid;(void)end;(void)g;return 0; /* Never fake native evidence. */
}
int nf_unified_health_verify(void *v,nf_reload_step op,int64_t end){
 (void)v;(void)op;(void)end;abort(); /* service dispatcher is mocked, not native proof */
}
int nf_topology_service_step_until(void *opaque,nf_reload_step op,int64_t end){
 nf_topology_service_context *svc=opaque;
 nf_unified_health *p=svc->verify_ctx;state *f=p->proof_ctx;
 assert(svc->verify==nf_unified_health_verify&&svc->timeout_ms==1000&&ms()<end);
 int64_t *saved=p->guest?&f->apply_end:&f->restore_end;
 if(!*saved)*saved=end;
 assert(*saved==end);
 if(op==NF_RELOAD_CHECK_GUARD)return 1;
 if(p->guest){
  assert(nf_live_next_matches(f->j,f->l));f->applied++;
  if(f->fail_next&&op==NF_RELOAD_NETWORK){f->deny=1;return 0;}
 }else{
  assert(nf_live_prior_matches(f->j,f->l));f->restored++;
  if(f->fail_prior)return 0;
 }
 return 1;
}
static int decision(void *v,int64_t deadline){
 state *f=v;assert(deadline>0);f->decisions++;return !f->deny;
}
static int management(void *v,int64_t end){
 state *f=v;assert(end==f->apply_end&&ms()<end);f->management++;return !f->mgmt_fail;
}
int main(void){
 umask(077);
 char l[]="/tmp/nf-coord-l-XXXXXX",n[]="/tmp/nf-coord-n-XXXXXX",j[]="/tmp/nf-coord-j-XXXXXX";
 assert(mkdtemp(l)&&mkdtemp(n)&&mkdtemp(j));
 int ld=open(l,O_RDONLY|O_DIRECTORY),nd=open(n,O_RDONLY|O_DIRECTORY),jd=open(j,O_RDONLY|O_DIRECTORY);
 assert(ld>=0&&nd>=0&&jd>=0);
 for(unsigned k=0;k<5;k++){put(ld,names[k],"prior");put(nd,names[k],"next");}
 state f={.j=jd,.l=ld};
 nf_unified_health prior={.uplink=NF_WIRED_DHCP,.guest=0,.proof=proof,.proof_ctx=&f};
 nf_unified_health next={.uplink=NF_WIRED_DHCP,.guest=1,.proof=proof,.proof_ctx=&f};
 nf_native_coordinator c={jd,ld,&prior,&next,decision,&f,management,&f,1000,3000};
 int64_t deadline=ms()/1000+20;char receipt[65];unsigned mask;
 c.next=NULL;
 assert(!nf_native_begin_review(&c,nd,deadline,id,owner)&&!f.decisions);
 c.next=&next;f.fail_next=1;
 assert(!nf_native_begin_review(&c,nd,deadline,id,owner));
 assert(f.applied==3&&f.restored==8&&f.deny&&f.apply_end==deadline*1000);
 assert(f.restore_end!=f.apply_end&&nf_live_receipt(jd,receipt)==2&&nf_live_receipt_ack(jd,id,2));
 f=(state){.j=jd,.l=ld,.fail_next=1,.fail_prior=1};
 assert(!nf_native_begin_review(&c,nd,deadline,id,owner));
 assert(f.restored==1&&nf_live_pending_scope(jd,&mask)&&nf_live_receipt(jd,receipt)==0);
 f.fail_prior=0;f.restore_end=0;unsigned decisions=f.decisions;
 c.next=NULL;c.decision=NULL;
 assert(nf_native_recover_review(&c)&&f.restored==9&&f.decisions==decisions);
 assert(nf_live_receipt(jd,receipt)==2&&nf_live_receipt_ack(jd,id,2));
 c.next=&next;c.decision=decision;f=(state){.j=jd,.l=ld};
 assert(nf_native_begin_review(&c,nd,deadline,id,owner)&&f.applied==8);
 f.mgmt_fail=1;
 assert(!nf_native_confirm_review(&c,deadline,id,owner)&&f.management==1);
 assert(nf_live_pending_scope(jd,&mask)&&nf_live_receipt(jd,receipt)==0);
 f.mgmt_fail=0;
 assert(!nf_native_confirm_review(&c,deadline+1,id,owner)&&f.management==1);
 assert(nf_native_confirm_review(&c,deadline,id,owner)&&f.management==2);
 assert(nf_live_receipt(jd,receipt)==1&&nf_live_receipt_ack(jd,id,1));
 assert(!nf_native_begin_review(&c,nd,ms()/1000-1,id,owner));
 for(unsigned k=0;k<5;k++){
  char b[32];snprintf(b,sizeof b,"prior.%s",names[k]);assert(!unlinkat(jd,b,0));
  snprintf(b,sizeof b,"next.%s",names[k]);assert(!unlinkat(jd,b,0));
  assert(!unlinkat(ld,names[k],0)&&!unlinkat(nd,names[k],0));
 }
 close(ld);close(nd);close(jd);assert(!rmdir(l)&&!rmdir(n)&&!rmdir(j));
 puts("PASS: separate prior/next profiles, shared seconds-to-ms deadline, independent rollback and failed-recovery pending retention");
 puts("PASS: bounded confirmation requires management and exact journal deadline; missing profile and expired apply rejected");
 return 0;
}
