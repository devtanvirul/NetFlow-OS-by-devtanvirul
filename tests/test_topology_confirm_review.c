/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "topology_confirm_review.h"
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
static int noop(void *ctx){(void)ctx;return 1;}
typedef struct {int j,l,deny,health_fail,mgmt_fail,revoke,tamper,guard_fail;unsigned decisions,health,management,restores;} fixture;
static int decision(void *opaque,int64_t deadline){
 fixture *f=opaque;assert(deadline==100);f->decisions++;return !f->deny;
}
static int step(void *opaque,nf_reload_step op){
 fixture *f=opaque;
 if(op==NF_RELOAD_CHECK_GUARD)return !f->guard_fail;
 if(nf_live_prior_matches(f->j,f->l)){f->restores++;return 1;}
 assert(op==NF_RELOAD_CHECK_HEALTH&&nf_live_next_matches(f->j,f->l));f->health++;return !f->health_fail;
}
static int management(void *opaque){
 fixture *f=opaque;f->management++;
 if(f->revoke)f->deny=1;
 if(f->tamper)set(f->l,"network","tampered");
 return !f->mgmt_fail;
}
int main(void){
 umask(077);
 char a[]="/tmp/nf-confirm-a-XXXXXX",b[]="/tmp/nf-confirm-b-XXXXXX",c[]="/tmp/nf-confirm-j-XXXXXX";
 assert(mkdtemp(a)&&mkdtemp(b)&&mkdtemp(c));
 int l=open(a,O_RDONLY|O_DIRECTORY),n=open(b,O_RDONLY|O_DIRECTORY),j=open(c,O_RDONLY|O_DIRECTORY);
 assert(l>=0&&n>=0&&j>=0);
 for(size_t i=0;i<NF_CONFIG_FILES;i++){set(l,names[i],"old");set(n,names[i],"new");}
 char receipt[65];unsigned mask;
 fixture f={.j=j,.l=l};nf_topology_confirmation conf={j,l,step,&f,decision,&f,management,&f};
 assert(nf_live_begin_owned(j,l,n,100,id,owner,noop,NULL));
 assert(!nf_topology_confirm_review(&conf,100,id,id)&&!f.decisions&&!f.restores);
 assert(!nf_topology_confirm_review(&conf,50,owner,owner)&&!f.decisions);
 f.guard_fail=1;
 assert(!nf_topology_confirm_review(&conf,50,id,owner)&&!f.health&&!f.management);
 f.guard_fail=0;f.health_fail=1;
 assert(!nf_topology_confirm_review(&conf,50,id,owner)&&f.health==1&&!f.management);
 f.health_fail=0;f.mgmt_fail=1;
 assert(!nf_topology_confirm_review(&conf,50,id,owner)&&f.management==1);
 f.mgmt_fail=0;f.revoke=1;
 assert(!nf_topology_confirm_review(&conf,50,id,owner)&&f.deny);
 assert(nf_live_pending_scope(j,&mask)&&nf_live_receipt(j,receipt)==0);
 f.revoke=0;f.deny=0;
 assert(nf_topology_confirm_review(&conf,50,id,owner));
 assert(nf_live_receipt(j,receipt)==1&&!strcmp(receipt,id));
 assert(!nf_topology_confirm_review(&conf,50,id,owner));
 assert(!nf_live_begin_owned(j,l,n,100,id,owner,noop,NULL));
 assert(nf_live_receipt_ack(j,id,1));
 for(size_t i=0;i<NF_CONFIG_FILES;i++)set(l,names[i],"old");
 f=(fixture){.j=j,.l=l,.tamper=1};
 assert(nf_live_begin_owned(j,l,n,100,id,owner,noop,NULL));
 assert(!nf_topology_confirm_review(&conf,50,id,owner)&&f.restores==8);
 assert(nf_live_receipt(j,receipt)==2&&nf_live_receipt_ack(j,id,2));
 f=(fixture){.j=j,.l=l,.guard_fail=1};
 assert(nf_live_begin_owned(j,l,n,100,id,owner,noop,NULL));
 assert(!nf_topology_confirm_review(&conf,100,id,owner)&&!f.restores);
 assert(nf_live_pending_scope(j,&mask)&&nf_live_next_matches(j,l));
 f.guard_fail=0;
 assert(!nf_topology_confirm_review(&conf,100,id,owner)&&f.restores==8&&!f.decisions);
 assert(nf_live_receipt(j,receipt)==2&&nf_live_receipt_ack(j,id,2));
 for(size_t i=0;i<NF_CONFIG_FILES;i++){
  char k[32];
  snprintf(k,sizeof k,"prior.%s",names[i]);assert(!unlinkat(j,k,0));
  snprintf(k,sizeof k,"next.%s",names[i]);assert(!unlinkat(j,k,0));
  assert(!unlinkat(l,names[i],0)&&!unlinkat(n,names[i],0));
 }
 close(j);close(l);close(n);assert(!rmdir(a)&&!rmdir(b)&&!rmdir(c));
 puts("PASS: owned confirmation requires guard, health, management and current session");
 puts("PASS: tamper and expiry invoke independent recovery, failed guard retains pending");
 puts("PASS: terminal receipt blocks new transaction until acknowledgement");
 return 0;
}
