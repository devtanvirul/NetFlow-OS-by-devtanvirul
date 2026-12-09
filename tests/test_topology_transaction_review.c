/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "topology_transaction_review.h"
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
 int fd=openat(d,name,O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW,0600);
 assert(fd>=0&&write(fd,s,strlen(s))==(ssize_t)strlen(s)&&!close(fd));
}
static void check(int d,const char *name,const char *s){
 char b[32];int fd=openat(d,name,O_RDONLY|O_NOFOLLOW);
 assert(fd>=0&&read(fd,b,sizeof b)==(ssize_t)strlen(s)&&!memcmp(b,s,strlen(s))&&!close(fd));
}
typedef struct {
 int j,l,expired,expire_on_network,fail_on_network,fail_recovery,block_guard,tamper;
 unsigned applies,restores,decisions;
} fixture;
static int decision(void *opaque,int64_t deadline){
 fixture *f=opaque;assert(deadline==100);f->decisions++;return !f->expired;
}
static int step(void *opaque,nf_reload_step op){
 fixture *f=opaque;
 if(op==NF_RELOAD_CHECK_GUARD)return !f->block_guard;
 if(nf_live_prior_matches(f->j,f->l)){
  f->restores++;
  return !f->fail_recovery;
 }
 assert(nf_live_next_matches(f->j,f->l));
 f->applies++;
 if(op==NF_RELOAD_NETWORK){
  if(f->expire_on_network)f->expired=1;
  if(f->fail_on_network)return 0;
 }
 if(op==NF_RELOAD_CHECK_HEALTH&&f->tamper)set(f->l,"network","changed");
 return 1;
}
int main(void){
 umask(077);
 char a[]="/tmp/nf-apply-a-XXXXXX",b[]="/tmp/nf-apply-b-XXXXXX",c[]="/tmp/nf-apply-j-XXXXXX";
 assert(mkdtemp(a)&&mkdtemp(b)&&mkdtemp(c));
 int l=open(a,O_RDONLY|O_DIRECTORY),n=open(b,O_RDONLY|O_DIRECTORY),j=open(c,O_RDONLY|O_DIRECTORY);
 assert(l>=0&&n>=0&&j>=0);
 for(size_t i=0;i<NF_CONFIG_FILES;i++){set(l,names[i],"old");set(n,names[i],"new");}
 char receipt[65];unsigned mask;
 fixture f={.j=j,.l=l,.block_guard=1};
 assert(!nf_topology_begin_review(j,l,n,100,id,owner,step,&f,decision,&f));
 assert(!nf_live_pending_scope(j,&mask)&&!f.applies&&!f.restores);
 f=(fixture){.j=j,.l=l};
 assert(nf_topology_begin_review(j,l,n,100,id,owner,step,&f,decision,&f));
 assert(f.applies==8&&!f.restores&&nf_live_next_matches(j,l));
 assert(nf_topology_recover_pending(j,l,step,&f)&&f.restores==8);
 assert(nf_live_receipt(j,receipt)==2&&!strcmp(receipt,id)&&nf_live_receipt_ack(j,id,2));
 f=(fixture){.j=j,.l=l,.expire_on_network=1};
 assert(!nf_topology_begin_review(j,l,n,100,id,owner,step,&f,decision,&f));
 assert(f.expired&&f.applies==3&&f.restores==8);
 assert(nf_live_receipt(j,receipt)==2&&nf_live_receipt_ack(j,id,2));
 f=(fixture){.j=j,.l=l,.fail_on_network=1,.fail_recovery=1};
 assert(!nf_topology_begin_review(j,l,n,100,id,owner,step,&f,decision,&f));
 assert(f.applies==3&&f.restores==1&&nf_live_pending_scope(j,&mask)&&nf_live_prior_matches(j,l));
 assert(nf_live_receipt(j,receipt)==0);
 f.fail_recovery=0;f.expired=1;unsigned before=f.decisions;
 assert(nf_topology_recover_pending(j,l,step,&f)&&f.restores==9&&f.decisions==before);
 assert(nf_live_receipt(j,receipt)==2&&nf_live_receipt_ack(j,id,2));
 f=(fixture){.j=j,.l=l,.tamper=1};
 assert(!nf_topology_begin_review(j,l,n,100,id,owner,step,&f,decision,&f));
 assert(f.applies==8&&f.restores==8);
 assert(nf_live_receipt(j,receipt)==2&&nf_live_receipt_ack(j,id,2));
 for(size_t i=0;i<NF_CONFIG_FILES;i++)check(l,names[i],"old");
 for(size_t i=0;i<NF_CONFIG_FILES;i++)set(n,names[i],"old");
 f=(fixture){.j=j,.l=l};
 assert(!nf_topology_begin_review(j,l,n,100,id,owner,step,&f,decision,&f)&&!f.decisions);
 for(size_t i=0;i<NF_CONFIG_FILES;i++){
  char k[32];
  snprintf(k,sizeof k,"prior.%s",names[i]);assert(!unlinkat(j,k,0));
  snprintf(k,sizeof k,"next.%s",names[i]);assert(!unlinkat(j,k,0));
  assert(!unlinkat(l,names[i],0)&&!unlinkat(n,names[i],0));
 }
 close(j);close(l);close(n);assert(!rmdir(a)&&!rmdir(b)&&!rmdir(c));
 puts("PASS: guarded topology publication and exact candidate readback");
 puts("PASS: expired session and service failure trigger independent recovery, failed recovery stays pending");
 puts("PASS: tampered candidate rejected and no-change transaction refused");
 return 0;
}
