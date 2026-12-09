/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "topology_recovery.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static const char *const names[]={"network","wireless","firewall","dhcp","opennds"};
static const char id[]="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const char owner[]="fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
static void set(int d,const char *name,const char *s){
 int f=openat(d,name,O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW,0600);
 assert(f>=0&&write(f,s,strlen(s))==(ssize_t)strlen(s)&&!close(f));
}
static void check(int d,const char *name,const char *s){
 char b[32];int f=openat(d,name,O_RDONLY|O_NOFOLLOW);
 assert(f>=0&&read(f,b,sizeof b)==(ssize_t)strlen(s)&&!memcmp(b,s,strlen(s))&&!close(f));
}
static int noop(void *ctx){(void)ctx;return 1;}
typedef struct {unsigned n,fail;int journal,active,tamper;} trace;
static int record(void *ctx,nf_reload_step step){
 trace *t=ctx;
 ++t->n;
 assert(t->n<=18);
 /* First guard check occurs before writes; all reload steps after restore. */
 if(t->n>1)assert(nf_live_prior_matches(t->journal,t->active));
 if(t->tamper&&step==NF_RELOAD_CHECK_GUARD&&t->n==18)set(t->active,"network","tampered");
 return t->n!=t->fail;
}
int main(void){
 umask(077);
 char a[]="/tmp/nf-rec-a-XXXXXX",b[]="/tmp/nf-rec-b-XXXXXX",c[]="/tmp/nf-rec-j-XXXXXX";
 assert(mkdtemp(a)&&mkdtemp(b)&&mkdtemp(c));
 int l=open(a,O_RDONLY|O_DIRECTORY),n=open(b,O_RDONLY|O_DIRECTORY),j=open(c,O_RDONLY|O_DIRECTORY);
 assert(l>=0&&n>=0&&j>=0);
 for(size_t i=0;i<NF_CONFIG_FILES;i++){set(l,names[i],"old");set(n,names[i],"new");}
 char receipt[65];unsigned mask;
 for(unsigned fail=1;fail<=18;fail++){
  assert(nf_live_begin_owned(j,l,n,100,id,owner,noop,NULL));
  trace t={.fail=fail,.journal=j,.active=l};
  assert(!nf_topology_recover_pending(j,l,record,&t)&&t.n==fail);
  assert(nf_live_pending_scope(j,&mask)&&mask==NF_CHANGE_ALL&&nf_live_receipt(j,receipt)==0);
  for(size_t i=0;i<NF_CONFIG_FILES;i++)check(l,names[i],fail==1?"new":"old");
  t=(trace){.journal=j,.active=l};
  assert(nf_topology_recover_pending(j,l,record,&t)&&t.n==18);
  assert(nf_live_receipt(j,receipt)==2&&!strcmp(receipt,id)&&nf_live_receipt_ack(j,id,2));
  for(size_t i=0;i<NF_CONFIG_FILES;i++)check(l,names[i],"old");
 }
 assert(nf_live_begin_owned(j,l,n,100,id,owner,noop,NULL));
 trace t={.journal=j,.active=l,.tamper=1};
 assert(!nf_topology_recover_pending(j,l,record,&t)&&t.n==18);
 assert(nf_live_pending_scope(j,&mask)&&!nf_live_prior_matches(j,l)&&nf_live_receipt(j,receipt)==0);
 t=(trace){.journal=j,.active=l};
 assert(nf_topology_recover_pending(j,l,record,&t)&&nf_live_receipt_ack(j,id,2));
 t=(trace){.journal=j,.active=l};
 assert(!nf_topology_recover_pending(j,l,record,&t)&&!t.n);
 for(size_t i=0;i<NF_CONFIG_FILES;i++)set(n,names[i],"old");
 assert(nf_live_begin_owned(j,l,n,100,id,owner,noop,NULL));
 assert(nf_live_pending_scope(j,&mask)&&!mask);
 assert(nf_topology_recover_pending(j,l,record,&t)&&t.n==18&&nf_live_receipt_ack(j,id,2));
 for(size_t i=0;i<NF_CONFIG_FILES;i++){
  char k[32];
  snprintf(k,sizeof k,"prior.%s",names[i]);assert(!unlinkat(j,k,0));
  snprintf(k,sizeof k,"next.%s",names[i]);assert(!unlinkat(j,k,0));
  assert(!unlinkat(l,names[i],0)&&!unlinkat(n,names[i],0));
 }
 close(j);close(l);close(n);assert(!rmdir(a)&&!rmdir(b)&&!rmdir(c));
 puts("PASS: guarded recovery retains pending at every failure and retries exact five-file restoration");
 puts("PASS: post-reload tampering rejected, owned receipt and no-change recovery");
 return 0;
}
