#define _GNU_SOURCE
#include "config_journal.h"
#include <assert.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
static void check(int d,const char *expect){char b[32];int f=openat(d,"active.conf",O_RDONLY);assert(f>=0);ssize_t n=read(f,b,sizeof b);assert(n==(ssize_t)strlen(expect)&&!memcmp(b,expect,(size_t)n));close(f);}
int main(void){char path[]="/tmp/nf-journal-XXXXXX";assert(mkdtemp(path));int d=open(path,O_RDONLY|O_DIRECTORY);assert(d>=0);int f=openat(d,"active.conf",O_CREAT|O_WRONLY|O_EXCL,0600);assert(f>=0&&write(f,"old",3)==3&&!fsync(f));close(f);assert(!fsync(d));
 pid_t pid=fork();assert(pid>=0);if(!pid){assert(nf_journal_begin(d,"new",3,1000));_exit(0);}int status;assert(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&!WEXITSTATUS(status));check(d,"new");f=openat(d,".active.conf.tmp",O_CREAT|O_WRONLY|O_EXCL,0600);assert(f>=0);close(f);close(d);d=open(path,O_RDONLY|O_DIRECTORY);assert(d>=0&&nf_journal_recover(d));check(d,"old");assert(nf_journal_recover(d));assert(nf_journal_begin(d,"new",3,1000));assert(!nf_journal_begin(d,"bad",3,1000));assert(!nf_journal_confirm(d,500,0));check(d,"new");assert(!nf_journal_confirm(d,1000,1));check(d,"old");assert(nf_journal_begin(d,"new",3,1000)&&nf_journal_confirm(d,500,1));assert(nf_journal_recover(d));check(d,"new");assert(!unlinkat(d,"active.conf",0)&&!unlinkat(d,"rollback.conf",0));assert(!symlinkat("/etc/passwd",d,"active.conf"));assert(!nf_journal_begin(d,"no",2,1000));assert(!unlinkat(d,"active.conf",0));close(d);assert(!rmdir(path));puts("durable private-file rollback and process-restart tests passed");return 0;}
