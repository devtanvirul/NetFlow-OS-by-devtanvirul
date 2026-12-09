/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "receipt_audit.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>
static const char id[]="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const char owner[]="fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
static const char *const names[]={"network","wireless","firewall","dhcp","opennds"};
static void sql(sqlite3 *d,const char *s){assert(sqlite3_exec(d,s,NULL,NULL,NULL)==SQLITE_OK);}
static void row(sqlite3 *d,const char *actor,const char *action){
 sqlite3_stmt *s=NULL;
 assert(sqlite3_prepare_v2(d,"INSERT INTO admin_audit(actor,action,subject,recorded_at) VALUES(?1,?2,?3,1)",-1,&s,NULL)==SQLITE_OK);
 assert(sqlite3_bind_text(s,1,actor,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_bind_text(s,2,action,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_bind_text(s,3,id,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_step(s)==SQLITE_DONE);
 assert(sqlite3_finalize(s)==SQLITE_OK);
}
static int count(sqlite3 *d,const char *action){
 sqlite3_stmt *s=NULL;
 assert(sqlite3_prepare_v2(d,"SELECT count(*) FROM admin_audit WHERE action=?1",-1,&s,NULL)==SQLITE_OK&&sqlite3_bind_text(s,1,action,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_step(s)==SQLITE_ROW);
 int n=sqlite3_column_int(s,0);assert(sqlite3_finalize(s)==SQLITE_OK);return n;
}
static void set(int d,const char *name,const char *s){
 int f=openat(d,name,O_WRONLY|O_CREAT|O_TRUNC,0600);
 assert(f>=0&&write(f,s,strlen(s))==(ssize_t)strlen(s)&&!close(f));
}
static int noop(void *p){(void)p;return 1;}
static int reject_ack(void *p){int *calls=p;(*calls)++;return 0;}
static void make(int j,int l,int n,int confirmed){
 assert(nf_live_begin_owned(j,l,n,100,id,owner,noop,NULL));
 if(confirmed)assert(nf_live_confirm_owned(j,l,50,1,id,owner,noop,NULL));
 else assert(nf_live_recover(j,l,noop,NULL));
}
static sqlite3 *open_db(const char *path){
 sqlite3 *d=NULL;assert(sqlite3_open_v2(path,&d,SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE|SQLITE_OPEN_NOFOLLOW,NULL)==SQLITE_OK);return d;
}
int main(void){
 umask(077);
 char root[]="/tmp/nf-audit-review-XXXXXX";assert(mkdtemp(root)&&!chdir(root));
 assert(!mkdir("journal",0700)&&!mkdir("live",0700)&&!mkdir("candidate",0700));
 int j=open("journal",O_RDONLY|O_DIRECTORY),l=open("live",O_RDONLY|O_DIRECTORY),n=open("candidate",O_RDONLY|O_DIRECTORY);
 assert(j>=0&&l>=0&&n>=0);
 for(size_t i=0;i<NF_CONFIG_FILES;i++){set(l,names[i],"old");set(n,names[i],"new");}
 sqlite3 *d=open_db("audit.sqlite");
 sql(d,"CREATE TABLE admin_audit(id INTEGER PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,subject TEXT NOT NULL,recorded_at INTEGER NOT NULL); CREATE TRIGGER audit_no_update BEFORE UPDATE ON admin_audit BEGIN SELECT RAISE(ABORT,'immutable audit'); END; CREATE TRIGGER audit_no_delete BEFORE DELETE ON admin_audit BEGIN SELECT RAISE(ABORT,'immutable audit'); END;");
 make(j,l,n,1);
 char receipt[65];
 assert(!nf_receipt_audit_reconcile(d,j,1700000000,1)&&nf_live_receipt(j,receipt)==1);
 assert(!count(d,"setup_tx_confirmed")&&sqlite3_get_autocommit(d));
 row(d,"alice","setup_apply_intent");
 sqlite3 *other=open_db("audit.sqlite");sql(other,"BEGIN IMMEDIATE");
 assert(!nf_receipt_audit_reconcile(d,j,1700000000,1)&&nf_live_receipt(j,receipt)==1);
 sql(other,"ROLLBACK");assert(sqlite3_close(other)==SQLITE_OK);
 /* Simulate durable DB commit before crash/receipt acknowledgement. */
 row(d,"alice","setup_tx_confirmed");assert(sqlite3_close(d)==SQLITE_OK);
 d=open_db("audit.sqlite");
 assert(nf_receipt_audit_reconcile(d,j,1700000000,1)&&nf_live_receipt(j,receipt)==0);
 assert(count(d,"setup_tx_confirmed")==1);
 assert(nf_receipt_audit_reconcile(d,j,1700000000,1)&&count(d,"setup_tx_confirmed")==1);
 /* Conflicting terminal must never consume a rollback receipt. */
 make(j,l,n,0);
 assert(!nf_receipt_audit_reconcile(d,j,1700000000,1)&&nf_live_receipt(j,receipt)==2);
 assert(!count(d,"setup_tx_rolledback")&&sqlite3_get_autocommit(d));
 assert(sqlite3_close(d)==SQLITE_OK);
 /* Separate legacy-schema DB without intent: recovery gets system actor. */
 d=open_db("rollback.sqlite");
 sql(d,"CREATE TABLE admin_audit(id INTEGER PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,subject TEXT NOT NULL,recorded_at INTEGER NOT NULL);");
 int calls=0;
 assert(!nf_receipt_audit_reconcile_checked(d,j,1700000000,1,reject_ack,&calls)&&calls==1);
 assert(nf_live_receipt(j,receipt)==2&&count(d,"setup_tx_rolledback")==1);
 assert(nf_receipt_audit_reconcile_checked(d,j,1700000000,1,noop,NULL)&&nf_live_receipt(j,receipt)==0);
 assert(count(d,"setup_tx_rolledback")==1);
 sqlite3_stmt *q=NULL;assert(sqlite3_prepare_v2(d,"SELECT actor FROM admin_audit",-1,&q,NULL)==SQLITE_OK&&sqlite3_step(q)==SQLITE_ROW&&!strcmp((const char*)sqlite3_column_text(q,0),"system:watchdog")&&sqlite3_finalize(q)==SQLITE_OK);
 assert(sqlite3_close(d)==SQLITE_OK);
 for(size_t i=0;i<NF_CONFIG_FILES;i++){
  char k[32];snprintf(k,sizeof k,"prior.%s",names[i]);assert(!unlinkat(j,k,0));
  snprintf(k,sizeof k,"next.%s",names[i]);assert(!unlinkat(j,k,0));
  assert(!unlinkat(l,names[i],0)&&!unlinkat(n,names[i],0));
 }
 close(j);close(l);close(n);
 assert(!rmdir("journal")&&!rmdir("live")&&!rmdir("candidate")&&!unlink("audit.sqlite")&&!unlink("rollback.sqlite")&&!chdir("/")&&!rmdir(root));
 puts("PASS: strict confirmed intent, SQLite writer contention preserves receipt, durable commit retry exactly once");
 puts("PASS: conflicting terminal rejected, orphan rollback durably attributed to watchdog");
 return 0;
}
