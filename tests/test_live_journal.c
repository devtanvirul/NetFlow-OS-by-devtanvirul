#define _GNU_SOURCE
#include "config_journal.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
static const char *const names[]={"network","wireless","firewall","dhcp","opennds"};
static void put(int d,const char *name,const char *s){int f=openat(d,name,O_WRONLY|O_CREAT|O_TRUNC,0600);assert(f>=0&&write(f,s,strlen(s))==(ssize_t)strlen(s)&&!fsync(f));assert(!close(f));}
static void check(int d,const char *name,const char *s){char b[32];int f=openat(d,name,O_RDONLY);assert(f>=0&&read(f,b,sizeof b)==(ssize_t)strlen(s)&&!memcmp(b,s,strlen(s)));close(f);}
typedef struct {int calls,fail;} fixture;
static int reload(void *ctx){fixture *f=ctx;f->calls++;return !f->fail;}
static int decide(void *ctx,int64_t deadline){assert(deadline==70);return reload(ctx);}
typedef struct {int calls,deny_at;} expiry_fixture;
static int expiry(void *ctx,int64_t deadline){expiry_fixture *e=ctx;assert(deadline==100);return ++e->calls<e->deny_at;}
int main(void){
 char a[]="/tmp/nf-live-j-XXXXXX",b[]="/tmp/nf-live-a-XXXXXX",c[]="/tmp/nf-live-c-XXXXXX";
 assert(mkdtemp(a)&&mkdtemp(b)&&mkdtemp(c));int j=open(a,O_RDONLY|O_DIRECTORY),l=open(b,O_RDONLY|O_DIRECTORY),n=open(c,O_RDONLY|O_DIRECTORY);
 assert(j>=0&&l>=0&&n>=0);
 for(size_t i=0;i<NF_CONFIG_FILES;i++){put(l,names[i],"old");put(n,names[i],"new");}
 fixture f={0,0};
 assert(!nf_live_firewall_only(l,n));
 for(size_t i=0;i<NF_CONFIG_FILES;i++)if(strcmp(names[i],"firewall"))put(n,names[i],"old");
 assert(nf_live_firewall_only(l,n));
 assert(!unlinkat(n,"firewall",0)&&!symlinkat("/dev/null",n,"firewall"));
 assert(!nf_live_firewall_only(l,n));
 assert(!unlinkat(n,"firewall",0));
 assert(!mkfifoat(n,"firewall",0600));
 assert(!nf_live_firewall_only(l,n)); /* no writer: must reject without blocking */
 assert(!unlinkat(n,"firewall",0));put(n,"firewall","new");
 int invalid=openat(n,"firewall",O_WRONLY|O_TRUNC);assert(invalid>=0&&write(invalid,"x\0y",3)==3&&!close(invalid));
 assert(!nf_live_firewall_only(l,n));put(n,"firewall","new");
 /* Parsing and publication must use a private copy, not a mutable input. */
 char copy_path[]="/tmp/nf-live-copy-XXXXXX";
 assert(mkdtemp(copy_path));int copy=open(copy_path,O_RDONLY|O_DIRECTORY);
 assert(copy>=0&&!nf_stage_snapshot(n,n)&&nf_stage_snapshot(n,copy));
 assert(!nf_stage_snapshot(n,copy));
 put(n,"firewall","changed after snapshot");
 put(n,"network","changed topology");
 assert(nf_live_firewall_only(l,copy)&&!nf_live_firewall_only(l,n));
 assert(nf_live_begin(j,l,copy,9,reload,&f));
 check(l,"firewall","new");check(l,"network","old");
 assert(nf_live_recover(j,l,reload,&f));
 for(size_t i=0;i<NF_CONFIG_FILES;i++)assert(!unlinkat(copy,names[i],0));
 assert(!close(copy)&&!rmdir(copy_path));
 put(n,"firewall","new");put(n,"network","old");
 assert(nf_live_begin(j,l,n,10,reload,&f));
 assert(nf_live_firewall_recovery_scope(j));
 put(j,"next.network","changed");
 assert(!nf_live_firewall_recovery_scope(j));
 assert(nf_live_recover(j,l,reload,&f));
 for(size_t i=0;i<NF_CONFIG_FILES;i++)put(n,names[i],"new");
 f.calls=0;
 assert(!nf_live_begin(j,j,n,10,reload,&f));
 assert(nf_live_begin(j,l,n,10,reload,&f)&&f.calls==1);
 assert(!nf_live_begin(j,l,n,10,reload,&f)&&!nf_live_confirm(j,l,5,0,reload,&f));
 for(size_t i=0;i<NF_CONFIG_FILES;i++)check(l,names[i],"new");
 assert(nf_live_poll(j,l,9,reload,&f)==0);
 f.fail=1;assert(nf_live_poll(j,l,10,reload,&f)==-1);
 assert(faccessat(j,"live.pending",F_OK,0)==0);
 for(size_t i=0;i<NF_CONFIG_FILES;i++)check(l,names[i],"old");
 f.fail=0;assert(nf_live_recover(j,l,reload,&f));assert(nf_live_poll(j,l,11,reload,&f)==0);
 assert(nf_live_begin(j,l,n,20,reload,&f));
 put(l,"network","tampered");assert(!nf_live_confirm(j,l,11,1,reload,&f));
 for(size_t i=0;i<NF_CONFIG_FILES;i++)check(l,names[i],"old");
 assert(nf_live_begin(j,l,n,30,reload,&f)&&nf_live_confirm(j,l,21,1,reload,&f));
 const char *id1="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
 const char *id2="fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
 assert(!nf_live_begin_bound(j,l,n,40,"invalid",reload,&f));
 assert(nf_live_begin_bound(j,l,n,40,id1,reload,&f));
 assert(!nf_live_confirm(j,l,31,1,reload,&f));
 assert(!nf_live_confirm_bound(j,l,31,1,id2,reload,&f));
 assert(!nf_live_confirm_bound(j,l,31,0,id1,reload,&f));
 fixture health={0,1};
 assert(!nf_live_confirm_bound_checked(j,l,31,1,id1,reload,&f,NULL,NULL));
 assert(!nf_live_confirm_bound_checked(j,l,31,1,id1,reload,&f,reload,&health));
 assert(health.calls==1&&faccessat(j,"live.pending",F_OK,0)==0);
 health.fail=0;
 assert(nf_live_confirm_bound_checked(j,l,31,1,id1,reload,&f,reload,&health)&&health.calls==2);
 assert(!nf_live_confirm_bound(j,l,32,1,id1,reload,&f));
 assert(nf_live_begin_bound(j,l,n,50,id2,reload,&f));
 assert(!nf_live_confirm_bound(j,l,42,1,id1,reload,&f));
 assert(nf_live_poll(j,l,50,reload,&f)==1);
 assert(!nf_live_confirm_bound(j,l,51,1,id2,reload,&f));
 assert(nf_live_begin_bound(j,l,n,60,id1,reload,&f)&&nf_live_confirm_bound(j,l,52,1,id1,reload,&f));
 assert(!nf_live_begin_owned(j,l,n,70,id1,"invalid",reload,&f));
 assert(nf_live_begin_owned(j,l,n,70,id1,id2,reload,&f));
 check(l,"network","new");
 assert(!nf_live_confirm_bound(j,l,61,1,id1,reload,&f));
 assert(!nf_live_confirm_owned(j,l,61,1,id1,id1,reload,&f));
 assert(faccessat(j,"live.pending",F_OK,0)==0);
 fixture decision={0,1};
 assert(!nf_live_confirm_guarded(j,l,61,id1,id2,reload,&f,NULL,NULL));
 assert(!nf_live_confirm_guarded(j,l,61,id1,id1,reload,&f,decide,&decision)&&decision.calls==0);
 assert(!nf_live_confirm_guarded(j,l,61,id1,id2,reload,&f,decide,&decision)&&decision.calls==1);
 assert(faccessat(j,"live.pending",F_OK,0)==0);
 decision.fail=0;
 assert(nf_live_confirm_guarded(j,l,61,id1,id2,reload,&f,decide,&decision)&&decision.calls==2);
 assert(!nf_live_confirm_owned(j,l,62,1,id1,id2,reload,&f));
 char receipt[65];
 assert(nf_live_receipt(j,receipt)==1&&!strcmp(receipt,id1));
 assert(!nf_live_begin_owned(j,l,n,80,id2,id1,reload,&f));
 assert(!nf_live_receipt_ack(j,id2,1)&&!nf_live_receipt_ack(j,id1,2));
 assert(nf_live_receipt_ack(j,id1,1)&&nf_live_receipt(j,receipt)==0);
 assert(nf_live_begin_owned(j,l,n,80,id1,id2,reload,&f));
 assert(nf_live_poll(j,l,80,reload,&f)==1);
 assert(nf_live_receipt(j,receipt)==2&&!strcmp(receipt,id1));
 assert(nf_live_receipt_ack(j,id1,2));
 assert(nf_live_begin_owned(j,l,n,90,id1,id2,reload,&f));
 assert(nf_live_recover(j,l,reload,&f));
 assert(nf_live_receipt(j,receipt)==2&&!strcmp(receipt,id1));
 assert(nf_live_receipt_ack(j,id1,2));
 /* Deny at every publication checkpoint, including after reload. */
 put(n,"firewall","different");
 assert(!nf_live_begin_owned_guarded(j,l,n,100,id1,id2,reload,&f,NULL,NULL));
 for(int cutoff=1;cutoff<=13;cutoff++){
  expiry_fixture e={0,cutoff};
  assert(!nf_live_begin_owned_guarded(j,l,n,100,id1,id2,reload,&f,expiry,&e));
  assert(e.calls==cutoff&&nf_live_poll(j,l,100,reload,&f)==0);
  for(size_t i=0;i<NF_CONFIG_FILES;i++)check(l,names[i],"new");
  if(cutoff<=6)assert(nf_live_receipt(j,receipt)==0);
  else{assert(nf_live_receipt(j,receipt)==2&&!strcmp(receipt,id1));assert(nf_live_receipt_ack(j,id1,2));}
 }
 expiry_fixture accepted={0,14};
 assert(nf_live_begin_owned_guarded(j,l,n,100,id1,id2,reload,&f,expiry,&accepted)&&accepted.calls==13);
 check(l,"firewall","different");
 assert(nf_live_recover(j,l,reload,&f)&&nf_live_receipt_ack(j,id1,2));
 puts("PASS: expiry at all 13 publication checkpoints retains exact baseline");
 for(size_t i=0;i<NF_CONFIG_FILES;i++){check(l,names[i],"new");char k[32];snprintf(k,sizeof k,"prior.%s",names[i]);assert(!unlinkat(j,k,0));snprintf(k,sizeof k,"next.%s",names[i]);assert(!unlinkat(j,k,0));assert(!unlinkat(l,names[i],0)&&!unlinkat(n,names[i],0));}
 close(j);close(l);close(n);assert(!rmdir(a)&&!rmdir(b)&&!rmdir(c));
 puts("PASS: cross-directory publication, rollback retry, exact and transaction-bound confirmation");return 0;
}
