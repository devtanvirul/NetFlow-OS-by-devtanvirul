#define _GNU_SOURCE
#include "config_journal.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static int source=-1, dest=-1, switched;
static const char *names[]={"network","wireless","firewall","dhcp","opennds"};
static void put(int d,const char *name,const char *s){int fd=openat(d,name,O_WRONLY|O_CREAT|O_TRUNC,0600);assert(fd>=0);assert(write(fd,s,strlen(s))==(ssize_t)strlen(s));assert(!close(fd));}
int __real_renameat(int,const char*,int,const char*);
int __wrap_renameat(int a,const char *b,int c,const char *d){
 int rc=__real_renameat(a,b,c,d);
 if(!rc&&c==dest&&!switched&&!strcmp(d,"network")){
  switched=1;
  for(size_t i=0;i<NF_CONFIG_FILES;i++)put(source,names[i],"generation-B");
 }
 return rc;
}
static void check(int d,const char *name,const char *s){char buf[32];int fd=openat(d,name,O_RDONLY);assert(fd>=0);ssize_t n=read(fd,buf,sizeof buf);assert(n==(ssize_t)strlen(s)&&!memcmp(buf,s,(size_t)n));assert(!close(fd));}
int main(void){
 char a[]="/tmp/nf-generation-src-XXXXXX",b[]="/tmp/nf-generation-dst-XXXXXX";
 assert(mkdtemp(a)&&mkdtemp(b));source=open(a,O_RDONLY|O_DIRECTORY);dest=open(b,O_RDONLY|O_DIRECTORY);assert(source>=0&&dest>=0);
 for(size_t i=0;i<NF_CONFIG_FILES;i++)put(source,names[i],"generation-A");
 assert(nf_stage_snapshot(source,dest)&&switched);
 check(dest,names[0],"generation-A");
 for(size_t i=1;i<NF_CONFIG_FILES;i++)check(dest,names[i],"generation-B");
 for(size_t i=0;i<NF_CONFIG_FILES;i++){assert(!unlinkat(source,names[i],0));assert(!unlinkat(dest,names[i],0));}
 assert(!close(source)&&!close(dest)&&!rmdir(a)&&!rmdir(b));
 puts("REPRODUCED: uncoordinated writer between file copies yields mixed-generation snapshot; NOT a production-safety pass");
 return 0;
}
