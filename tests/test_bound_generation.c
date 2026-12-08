#define _GNU_SOURCE
#include "config_journal.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
static const char *names[]={"network","wireless","firewall","dhcp","opennds"};
static void fill(int d,const char *v){for(size_t i=0;i<NF_CONFIG_FILES;i++){int f=openat(d,names[i],O_CREAT|O_TRUNC|O_WRONLY,0600);assert(f>=0&&write(f,v,strlen(v))==(ssize_t)strlen(v)&&!close(f));}}
static void check(int d,const char *v){for(size_t i=0;i<NF_CONFIG_FILES;i++){char b[32];int f=openat(d,names[i],O_RDONLY);assert(f>=0&&read(f,b,sizeof b)==(ssize_t)strlen(v)&&!memcmp(b,v,strlen(v))&&!close(f));assert(!unlinkat(d,names[i],0));}}
int main(void){
 char jp[]="/tmp/nf-bound-j-XXXXXX",sp[]="/tmp/nf-bound-s-XXXXXX",dp[]="/tmp/nf-bound-d-XXXXXX";
 assert(mkdtemp(jp)&&mkdtemp(sp)&&mkdtemp(dp));int j=open(jp,O_RDONLY|O_DIRECTORY),s=open(sp,O_RDONLY|O_DIRECTORY),d=open(dp,O_RDONLY|O_DIRECTORY);assert(j>=0&&s>=0&&d>=0&&!flock(j,LOCK_EX));
 char a[65],b[65],g[65],h[65];memset(a,'a',64);a[64]=0;memset(b,'b',64);b[64]=0;memset(g,'1',64);g[64]=0;memset(h,'2',64);h[64]=0;
 fill(s,"first");assert(nf_stage_generation_publish(j,s));assert(!nf_stage_generation_snapshot_bound(j,d,a,g));assert(nf_stage_generation_snapshot(j,d));check(d,"first");
 assert(nf_stage_generation_publish_bound(j,s,a,g));assert(!nf_stage_generation_snapshot(j,d)&&!nf_stage_generation_snapshot_bound(j,d,b,g)&&!nf_stage_generation_snapshot_bound(j,d,a,h));
 assert(nf_stage_generation_snapshot_bound(j,d,a,g));check(d,"first");
 fill(s,"second");assert(nf_stage_generation_publish_bound(j,s,a,h));assert(!nf_stage_generation_snapshot_bound(j,d,a,g));assert(nf_stage_generation_snapshot_bound(j,d,a,h));check(d,"second");
 assert(!nf_stage_generation_publish_bound(j,s,NULL,h));assert(nf_stage_generation_snapshot_bound(j,d,a,h));check(d,"second");
 assert(nf_stage_generation_publish_bound(j,s,b,g));assert(!nf_stage_generation_snapshot_bound(j,d,a,h));assert(nf_stage_generation_snapshot_bound(j,d,b,g));check(d,"second");
 assert(!unlinkat(j,"stage.generation",0));for(size_t i=0;i<NF_CONFIG_FILES;i++)assert(!unlinkat(s,names[i],0));assert(!close(j)&&!close(s)&&!close(d)&&!rmdir(jp)&&!rmdir(sp)&&!rmdir(dp));
 puts("PASS: bound generation publication, owner mismatch, stale generation, legacy separation and replacement");return 0;
}
