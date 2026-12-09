/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "tx_firewall_poll.h"
#include "receipt_audit.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
static const char id[]="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const char owner[]="fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
static const char *const names[]={"network","wireless","firewall","dhcp","opennds"};
typedef struct {int j,l,closed,health_fail,open_fail,crash,opens,audits;} state;
static void put(int d,const char *name,const char *v){
 int f=openat(d,name,O_CREAT|O_TRUNC|O_WRONLY|O_NOFOLLOW,0600);
 assert(f>=0&&write(f,v,strlen(v))==(ssize_t)strlen(v)&&!fsync(f)&&!close(f));
 assert(!fsync(d));
}
static sqlite3 *db_open(void){
 sqlite3 *d=NULL;assert(sqlite3_open_v2("audit.sqlite",&d,SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE|SQLITE_OPEN_NOFOLLOW,NULL)==SQLITE_OK);return d;
}
static int count(void){
 sqlite3 *d=db_open();sqlite3_stmt *q=NULL;
 assert(sqlite3_prepare_v2(d,"SELECT count(*) FROM admin_audit WHERE action='setup_tx_rolledback'",-1,&q,NULL)==SQLITE_OK&&sqlite3_step(q)==SQLITE_ROW);
 int n=sqlite3_column_int(q,0);sqlite3_finalize(q);assert(sqlite3_close(d)==SQLITE_OK);return n;
}
static int noop(void *v){(void)v;return 1;}
static int close_guard(void *v){state *f=v;f->closed=1;return 1;}
static int health(void *v){state *f=v;assert(f->closed);return !f->health_fail;}
static int audit(void *v){
 state *f=v;char actual[65];
 assert(f->closed&&nf_live_receipt(f->j,actual)==2&&!strcmp(actual,id)&&nf_live_release_matches(f->j,f->l,2,id));
 sqlite3 *d=db_open();f->audits++;
 int ok=nf_receipt_audit_reconcile(d,f->j,1700000000,1);
 assert(sqlite3_close(d)==SQLITE_OK);return ok;
}
static int open_idle(void *v){state *f=v;char actual[65];assert(f->closed&&nf_live_release_status(f->j,actual)==0);f->closed=0;return 1;}
static int open_release(void *v){
 state *f=v;char actual[65];
 assert(f->closed&&nf_live_receipt(f->j,actual)==0&&nf_live_release_matches(f->j,f->l,2,id)&&count()==1);
 f->opens++;
 if(f->crash)_exit(91);
 if(f->open_fail)return 0;
 f->closed=0;return 1;
}
static int finish(state *f){
 return nf_tx_firewall_finish_durable(f->j,f->l,close_guard,health,audit,open_idle,open_release,f);
}
int main(void){
 umask(077);char root[]="/tmp/nf-release-XXXXXX";assert(mkdtemp(root)&&!chdir(root));
 assert(!mkdir("journal",0700)&&!mkdir("live",0700)&&!mkdir("candidate",0700));
 int j=open("journal",O_RDONLY|O_DIRECTORY),l=open("live",O_RDONLY|O_DIRECTORY),n=open("candidate",O_RDONLY|O_DIRECTORY);
 assert(j>=0&&l>=0&&n>=0);
 for(unsigned i=0;i<5;i++){put(l,names[i],"prior");put(n,names[i],i==2?"next":"prior");}
 sqlite3 *d=db_open();
 assert(sqlite3_exec(d,"CREATE TABLE admin_audit(id INTEGER PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,subject TEXT NOT NULL,recorded_at INTEGER NOT NULL);",NULL,NULL,NULL)==SQLITE_OK);
 assert(sqlite3_close(d)==SQLITE_OK);
 assert(!flock(j,LOCK_EX)&&nf_live_begin_owned(j,l,n,100,id,owner,noop,NULL)&&nf_live_firewall_recover(j,l,noop,NULL)&&!flock(j,LOCK_UN));
 state f={.j=j,.l=l,.crash=1};char actual[65];
 pid_t child=fork();assert(child>=0);
 if(!child){
  int cj=open("journal",O_RDONLY|O_DIRECTORY);assert(cj>=0&&!flock(cj,LOCK_EX));f.j=cj;
  (void)finish(&f);_exit(92);
 }
 int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==91);
 assert(!flock(j,LOCK_EX));
 assert(nf_live_receipt(j,actual)==0&&nf_live_release_status(j,actual)==2&&!strcmp(actual,id)&&count()==1);
 f.crash=0;
 assert(!nf_live_begin_owned(j,l,n,200,id,owner,noop,NULL));
 put(l,"wireless","external");
 assert(!finish(&f)&&f.closed&&!f.opens&&!f.audits&&nf_live_release_status(j,actual)==2);
 put(l,"wireless","prior");
 f.health_fail=1;assert(!finish(&f)&&f.closed&&!f.opens);f.health_fail=0;
 f.open_fail=1;assert(!finish(&f)&&f.closed&&f.opens==1&&nf_live_release_status(j,actual)==2);
 f.open_fail=0;assert(finish(&f)&&!f.closed&&f.opens==2&&!f.audits&&nf_live_release_status(j,actual)==0&&count()==1);
 assert(finish(&f)&&!f.closed&&count()==1);
 assert(!symlinkat("missing",j,"live.release"));
 assert(!finish(&f)&&f.closed&&nf_live_release_status(j,actual)==-1&&!nf_live_begin_owned(j,l,n,200,id,owner,noop,NULL));
 assert(!unlinkat(j,"live.release",0));
 for(unsigned i=0;i<5;i++){
  char name[32];snprintf(name,sizeof name,"prior.%s",names[i]);assert(!unlinkat(j,name,0));
  snprintf(name,sizeof name,"next.%s",names[i]);assert(!unlinkat(j,name,0));
  assert(!unlinkat(l,names[i],0)&&!unlinkat(n,names[i],0));
 }
 close(j);close(l);close(n);
 assert(!rmdir("journal")&&!rmdir("live")&&!rmdir("candidate")&&!unlink("audit.sqlite")&&!chdir("/")&&!rmdir(root));
 puts("PASS: durable release survives process exit after SQLite commit and receipt ack; drift, failed health/open and unsafe marker block retry; exactly one audit");
 return 0;
}
