#define _GNU_SOURCE
#include "config_journal.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
static const char *const names[]={"network","wireless","firewall","dhcp","opennds"};
static void put(int d,const char *name,const char *s){int f=openat(d,name,O_WRONLY|O_CREAT|O_TRUNC,0600);assert(f>=0&&write(f,s,strlen(s))==(ssize_t)strlen(s)&&!fsync(f));close(f);assert(!fsync(d));}
static void check(int d,const char *name,const char *s){char b[32];int f=openat(d,name,O_RDONLY);assert(f>=0&&read(f,b,sizeof b)==(ssize_t)strlen(s)&&!memcmp(b,s,strlen(s)));close(f);}
int main(void){char path[]="/tmp/nf-multi-XXXXXX";assert(mkdtemp(path));int d=open(path,O_RDONLY|O_DIRECTORY);assert(d>=0);nf_config_blob c[NF_CONFIG_FILES];for(size_t i=0;i<NF_CONFIG_FILES;i++){put(d,names[i],names[i]);c[i]=(nf_config_blob){"new",3};}
 pid_t p=fork();assert(p>=0);if(!p){assert(nf_multi_begin(d,c,1000));_exit(0);}int status;assert(waitpid(p,&status,0)==p&&WIFEXITED(status)&&!WEXITSTATUS(status));for(size_t i=0;i<NF_CONFIG_FILES;i++)check(d,names[i],"new");put(d,"network","partial");assert(nf_multi_recover(d)&&nf_multi_recover(d));for(size_t i=0;i<NF_CONFIG_FILES;i++)check(d,names[i],names[i]);
 assert(nf_multi_begin(d,c,1000));assert(!nf_multi_begin(d,c,1000)&&!nf_multi_confirm(d,500,0));assert(!nf_multi_confirm(d,1000,1));for(size_t i=0;i<NF_CONFIG_FILES;i++)check(d,names[i],names[i]);assert(nf_multi_poll(d,500)==0);assert(nf_multi_begin(d,c,1000));assert(nf_multi_poll(d,999)==0);assert(nf_multi_poll(d,1000)==1);assert(nf_multi_poll(d,1001)==0);for(size_t i=0;i<NF_CONFIG_FILES;i++)check(d,names[i],names[i]);assert(nf_multi_begin(d,c,1000));assert(nf_multi_poll(d,-1)==1);assert(nf_multi_begin(d,c,1000)&&nf_multi_confirm(d,500,1)&&nf_multi_recover(d));for(size_t i=0;i<NF_CONFIG_FILES;i++){check(d,names[i],"new");char name[32];snprintf(name,sizeof name,"saved.%s",names[i]);assert(!unlinkat(d,name,0)&&!unlinkat(d,names[i],0));}close(d);assert(!rmdir(path));puts("five-file private UCI staging journal recovery tests passed");return 0;}
