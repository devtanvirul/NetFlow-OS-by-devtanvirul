/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "pending_evidence.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
static const char *names[]={"network","wireless","firewall","dhcp","opennds"};
static const char id[]="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const char owner[]="fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
static void put(int d,const char *n,const char *v){
 int f=openat(d,n,O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW,0600);
 assert(f>=0&&write(f,v,strlen(v))==(ssize_t)strlen(v)&&!close(f));
}
typedef struct {int active,calls,fail,drift;} fixture;
static int observe(void *opaque){
 fixture *f=opaque;f->calls++;
 if(f->drift)put(f->active,"wireless","drift");
 return !f->fail;
}
static int noop(void *p){(void)p;return 1;}
int main(void){
 umask(077);
 char j[]="/tmp/nf-bind-j-XXXXXX",l[]="/tmp/nf-bind-l-XXXXXX",c[]="/tmp/nf-bind-c-XXXXXX";
 assert(mkdtemp(j)&&mkdtemp(l)&&mkdtemp(c));
 int jd=open(j,O_RDONLY|O_DIRECTORY),ld=open(l,O_RDONLY|O_DIRECTORY),cd=open(c,O_RDONLY|O_DIRECTORY);
 assert(jd>=0&&ld>=0&&cd>=0&&!flock(jd,LOCK_EX|LOCK_NB));
 for(unsigned i=0;i<5;i++){put(ld,names[i],"prior");put(cd,names[i],i==2?"next":"prior");}
 fixture f={.active=ld};
 unsigned scope=99;
 assert(!nf_live_owned_pending_matches(jd,ld,1,&scope)&&scope==0);
 assert(!nf_pending_evidence(jd,ld,1,observe,&f)&&f.calls==0);
 assert(nf_live_begin_owned(jd,ld,cd,20,id,owner,noop,NULL));
 assert(!nf_pending_evidence(jd,ld,0,observe,&f)&&f.calls==0);
 assert(nf_pending_evidence(jd,ld,1,observe,&f)&&f.calls==1);
 f.fail=1;assert(!nf_pending_evidence(jd,ld,1,observe,&f)&&f.calls==2);
 f.fail=0;f.drift=1;assert(!nf_pending_evidence(jd,ld,1,observe,&f)&&f.calls==3);
 put(ld,"wireless","prior");put(ld,"firewall","prior");f.drift=0;
 assert(nf_pending_evidence(jd,ld,0,observe,&f)&&f.calls==4);
 assert(nf_live_recover(jd,ld,noop,NULL)&&nf_live_receipt_ack(jd,id,2));
 assert(!nf_pending_evidence(jd,ld,0,observe,&f)&&f.calls==4);
 assert(nf_live_begin_bound(jd,ld,cd,20,id,noop,NULL));
 assert(!nf_pending_evidence(jd,ld,1,observe,&f)&&f.calls==4);
 assert(nf_live_recover(jd,ld,noop,NULL));
 put(cd,"network","different");
 assert(nf_live_begin_owned(jd,ld,cd,20,id,owner,noop,NULL));
 assert(!nf_pending_evidence(jd,ld,1,observe,&f)&&f.calls==4);
 assert(nf_live_recover(jd,ld,noop,NULL)&&nf_live_receipt_ack(jd,id,2));
 for(unsigned i=0;i<5;i++){
  char n[32];snprintf(n,sizeof n,"prior.%s",names[i]);assert(!unlinkat(jd,n,0));
  snprintf(n,sizeof n,"next.%s",names[i]);assert(!unlinkat(jd,n,0));
  assert(!unlinkat(ld,names[i],0)&&!unlinkat(cd,names[i],0));
 }
 close(jd);close(ld);close(cd);assert(!rmdir(j)&&!rmdir(l)&&!rmdir(c));
 puts("PASS: exact owned pending prior/next binding, drift during observation, missing/ownerless and topology scope rejection");
 return 0;
}
