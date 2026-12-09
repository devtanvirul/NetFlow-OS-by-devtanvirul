/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "topology_reload.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *const names[]={"network","wireless","firewall","dhcp","opennds"};
static void put(int d,const char *name,const void *s,size_t n){
 int f=openat(d,name,O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW,0600);
 assert(f>=0&&write(f,s,n)==(ssize_t)n&&!close(f));
}
static void set(int d,const char *name,const char *s){put(d,name,s,strlen(s));}
static int reload(void *ctx){(void)ctx;return 1;}
typedef struct {nf_reload_step seen[32];unsigned n,fail;} trace;
static int record(void *ctx,nf_reload_step step){
 trace *t=ctx;assert(t->n<32);t->seen[t->n++]=step;
 return t->n!=t->fail;
}
static void order(unsigned scope,const nf_reload_step *expected,unsigned n){
 trace t={0};
 assert(nf_topology_reload(scope,record,&t)&&t.n==n);
 assert(!memcmp(t.seen,expected,n*sizeof *expected));
 for(unsigned i=1;i<=n;i++){
  t=(trace){.fail=i};
  assert(!nf_topology_reload(scope,record,&t)&&t.n==i);
 }
}
int main(void){
 umask(077);
 char a[]="/tmp/nf-scope-a-XXXXXX",b[]="/tmp/nf-scope-b-XXXXXX",c[]="/tmp/nf-scope-j-XXXXXX";
 assert(mkdtemp(a)&&mkdtemp(b)&&mkdtemp(c));
 int l=open(a,O_RDONLY|O_DIRECTORY),n=open(b,O_RDONLY|O_DIRECTORY),j=open(c,O_RDONLY|O_DIRECTORY);
 assert(l>=0&&n>=0&&j>=0);
 for(size_t i=0;i<NF_CONFIG_FILES;i++){set(l,names[i],"old");set(n,names[i],"old");}
 unsigned mask=99;
 assert(nf_live_change_scope(l,n,&mask)&&mask==0);
 for(size_t i=0;i<NF_CONFIG_FILES;i++){
  set(n,names[i],"new");assert(nf_live_change_scope(l,n,&mask)&&mask==(1u<<i));
  set(n,names[i],"old");
 }
 set(n,"network","new");set(n,"wireless","new");set(n,"dhcp","new");set(n,"opennds","new");
 assert(nf_live_change_scope(l,n,&mask)&&mask==(NF_CHANGE_ALL&~NF_CHANGE_FIREWALL));
 assert(!nf_live_firewall_only(l,n)); /* production restriction unchanged */
 assert(!nf_live_change_scope(l,l,&mask)&&mask==0);
 assert(!nf_live_change_scope(l,n,NULL));
 assert(!unlinkat(n,"firewall",0)&&!symlinkat("/dev/null",n,"firewall"));
 assert(!nf_live_change_scope(l,n,&mask)&&mask==0);
 assert(!unlinkat(n,"firewall",0)&&!mkfifoat(n,"firewall",0600));
 assert(!nf_live_change_scope(l,n,&mask)&&mask==0);
 assert(!unlinkat(n,"firewall",0));put(n,"firewall","x\0y",3);
 assert(!nf_live_change_scope(l,n,&mask)&&mask==0);
 set(n,"firewall","new");
 assert(!nf_live_pending_scope(j,&mask)&&mask==0);
 /* Actual existing journal in isolated dirs, not any native service. */
 assert(nf_live_begin(j,l,n,100,reload,NULL));
 assert(nf_live_pending_scope(j,&mask)&&mask==NF_CHANGE_ALL);
 assert(!nf_live_firewall_recovery_scope(j));
 assert(nf_live_recover(j,l,reload,NULL));
 assert(!nf_live_pending_scope(j,&mask)&&mask==0);
 assert(nf_live_change_scope(l,n,&mask)&&mask==NF_CHANGE_ALL);
 static const nf_reload_step full[]={
 NF_RELOAD_CHECK_GUARD,NF_RELOAD_STOP_WEB,NF_RELOAD_CHECK_GUARD,
 NF_RELOAD_STOP_OPENNDS,NF_RELOAD_CHECK_GUARD,NF_RELOAD_NETWORK,NF_RELOAD_CHECK_GUARD,
 NF_RELOAD_FIREWALL,NF_RELOAD_CHECK_GUARD,NF_RELOAD_DHCP,NF_RELOAD_CHECK_GUARD,
 NF_RELOAD_START_OPENNDS,NF_RELOAD_CHECK_GUARD,NF_RELOAD_START_WEB,NF_RELOAD_CHECK_GUARD,
 NF_RELOAD_CHECK_HEALTH,NF_RELOAD_CHECK_GUARD};
 static const nf_reload_step fw[]={NF_RELOAD_CHECK_GUARD,NF_RELOAD_FIREWALL,
 NF_RELOAD_CHECK_GUARD,NF_RELOAD_CHECK_HEALTH,NF_RELOAD_CHECK_GUARD};
 for(unsigned m=1;m<=NF_CHANGE_ALL;m++)
  if(m==NF_CHANGE_FIREWALL)order(m,fw,sizeof fw/sizeof *fw);
  else order(m,full,sizeof full/sizeof *full);
 trace t={0};
 assert(!nf_topology_reload(0,record,&t)&&!nf_topology_reload(32,record,&t)&&t.n==0);
 assert(!nf_topology_reload(NF_CHANGE_ALL,NULL,&t));
 for(size_t i=0;i<NF_CONFIG_FILES;i++){
  char k[32];
  snprintf(k,sizeof k,"prior.%s",names[i]);assert(!unlinkat(j,k,0));
  snprintf(k,sizeof k,"next.%s",names[i]);assert(!unlinkat(j,k,0));
  assert(!unlinkat(l,names[i],0)&&!unlinkat(n,names[i],0));
 }
 close(j);close(l);close(n);assert(!rmdir(a)&&!rmdir(b)&&!rmdir(c));
 puts("PASS: exact change scope, durable journal snapshot scope and existing firewall restriction");
 puts("PASS: guarded reload order for all 31 masks and rejection at every operation");
 return 0;
}
