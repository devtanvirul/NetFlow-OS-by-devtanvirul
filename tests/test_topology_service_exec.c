/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "topology_service_exec.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static int fake(const char *path,const char *verb){
 char ch;
 if(getenv("NF_FIXTURE_PRIVATE")||!getenv("LC_ALL")||
    strcmp(getenv("LC_ALL"),"C")||read(0,&ch,1)!=0||
    fcntl(77,F_GETFD)!=-1||errno!=EBADF)return 93;
 FILE *f=fopen("calls","a");
 if(!f)return 94;
 if(fprintf(f,"%s %s\n",path,verb)<0||fclose(f))return 95;
 if(!access("fail",F_OK))return 9;
 if(!access("slow",F_OK)){
  struct timespec t={2,0};nanosleep(&t,NULL);
 }
 return 0;
}
typedef struct {unsigned guards,ready;nf_reload_step reject;int deny;} probe;
static int verify(void *opaque,nf_reload_step step,int64_t end){
 probe *p=opaque;struct timespec t;
 assert(!clock_gettime(CLOCK_MONOTONIC,&t));
 assert(end>(int64_t)t.tv_sec*1000+t.tv_nsec/1000000);
 if(step==NF_RELOAD_CHECK_GUARD)p->guards++;
 else p->ready++;
 return !p->deny||step!=p->reject;
}
static void marker(const char *name){
 int fd=open(name,O_WRONLY|O_CREAT|O_EXCL,0600);assert(fd>=0&&!close(fd));
}
static void calls(const char *expected){
 FILE *f=fopen("calls","r");char b[2048]={0};
 if(!*expected){assert(!f&&errno==ENOENT);return;}
 assert(f);
 size_t n=fread(b,1,sizeof b-1,f);
 assert(!ferror(f)&&feof(f)&&!fclose(f));
 assert(n==strlen(expected)&&!strcmp(b,expected)&&!unlink("calls"));
}
int main(int argc,char **argv){
 if(argc==2)return fake(argv[0],argv[1]);
 assert(argc==1);
 char path[]="/tmp/nf-service-review-XXXXXX";assert(mkdtemp(path)&&!chdir(path));
 assert(!setenv("NF_FIXTURE_PRIVATE","fixture-only",1));
 int fd=open("/dev/null",O_RDONLY);assert(fd>=0&&dup2(fd,77)==77);if(fd!=77)close(fd);
 probe p={0};nf_topology_service_context c={verify,&p,10000};
 assert(nf_topology_reload(NF_CHANGE_NETWORK,nf_topology_service_step,&c));
 calls("/etc/init.d/netflow-web stop\n"
       "/etc/init.d/opennds stop\n"
       "/etc/init.d/network reload\n"
       "/sbin/wifi reload\n"
       "/etc/init.d/firewall reload\n"
       "/etc/init.d/dnsmasq restart\n"
       "/etc/init.d/odhcpd restart\n"
       "/etc/init.d/opennds start\n"
       "/etc/init.d/netflow-web start\n");
 /* Nine outer guard checks plus two checks for each of nine commands. */
 assert(p.ready==8&&p.guards==27);
 p=(probe){.deny=1,.reject=NF_RELOAD_CHECK_GUARD};
 assert(!nf_topology_service_step(&c,NF_RELOAD_NETWORK));calls("");
 p=(probe){.deny=1,.reject=NF_RELOAD_NETWORK};
 assert(!nf_topology_service_step(&c,NF_RELOAD_NETWORK));
 calls("/etc/init.d/network reload\n/sbin/wifi reload\n");
 p=(probe){0};
 marker("fail");assert(!nf_topology_service_step(&c,NF_RELOAD_NETWORK));
 calls("/etc/init.d/network reload\n");assert(!unlink("fail"));
 marker("slow");c.timeout_ms=400;
 struct timespec start,end;
 assert(!clock_gettime(CLOCK_MONOTONIC,&start));
 assert(!nf_topology_service_step(&c,NF_RELOAD_NETWORK));
 assert(!clock_gettime(CLOCK_MONOTONIC,&end));
 int64_t elapsed=(end.tv_sec-start.tv_sec)*1000+(end.tv_nsec-start.tv_nsec)/1000000;
 assert(elapsed>=350&&elapsed<1800);
 calls("/etc/init.d/network reload\n");assert(!unlink("slow"));
 c.timeout_ms=10000;
 assert(!nf_topology_service_step_until(&c,NF_RELOAD_NETWORK,0));calls("");
 marker("slow");
 assert(!clock_gettime(CLOCK_MONOTONIC,&start));
 int64_t absolute=(int64_t)start.tv_sec*1000+start.tv_nsec/1000000+400;
 assert(!nf_topology_service_step_until(&c,NF_RELOAD_NETWORK,absolute));
 assert(!clock_gettime(CLOCK_MONOTONIC,&end));
 elapsed=(end.tv_sec-start.tv_sec)*1000+(end.tv_nsec-start.tv_nsec)/1000000;
 assert(elapsed>=350&&elapsed<1800);
 calls("/etc/init.d/network reload\n");assert(!unlink("slow"));
 c.timeout_ms=10001;assert(!nf_topology_service_step(&c,NF_RELOAD_NETWORK));calls("");
 c.timeout_ms=10000;assert(!nf_topology_service_step(&c,(nf_reload_step)99));calls("");
 c.verify=NULL;assert(!nf_topology_service_step(&c,NF_RELOAD_FIREWALL));calls("");
 assert(!close(77)&&!chdir("/")&&!rmdir(path));
 puts("PASS: fixed service argv order, guard and health verification, isolated environment and FD closure");
 puts("PASS: command failure and timeout prevent subsequent service invocation");
 return 0;
}
