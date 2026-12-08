#define _GNU_SOURCE
#include "stage_audit.h"
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>
static void sql(sqlite3 *d,const char *s){assert(sqlite3_exec(d,s,NULL,NULL,NULL)==SQLITE_OK);}
static int scalar(sqlite3 *d,const char *s){sqlite3_stmt *q=NULL;assert(sqlite3_prepare_v2(d,s,-1,&q,NULL)==SQLITE_OK&&sqlite3_step(q)==SQLITE_ROW);int v=sqlite3_column_int(q,0);assert(sqlite3_finalize(q)==SQLITE_OK);return v;}
int main(void){
 char path[]="/tmp/nf-audit-index-XXXXXX",backup[]="/tmp/nf-audit-backup-XXXXXX";int fd=mkstemp(path),bf=mkstemp(backup);assert(fd>=0&&bf>=0&&!close(fd)&&!close(bf));
 sqlite3 *d=NULL,*b=NULL;assert(sqlite3_open(path,&d)==SQLITE_OK&&sqlite3_open(backup,&b)==SQLITE_OK);
 sql(d,"PRAGMA user_version=5; CREATE TABLE admin_audit(id INTEGER PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,subject TEXT NOT NULL,recorded_at INTEGER NOT NULL);CREATE TRIGGER audit_no_update BEFORE UPDATE ON admin_audit BEGIN SELECT RAISE(ABORT,'immutable audit');END;CREATE TRIGGER audit_no_delete BEFORE DELETE ON admin_audit BEGIN SELECT RAISE(ABORT,'immutable audit');END;");
 sql(d,"WITH RECURSIVE seq(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM seq WHERE x<400000) INSERT INTO admin_audit(actor,action,subject,recorded_at) SELECT 'fixture','login','fixture',1 FROM seq;");
 char tx[65],g[65],other[65],subject[130],statement[512];memset(tx,'a',64);tx[64]=0;memset(g,'1',64);g[64]=0;memset(other,'2',64);other[64]=0;assert(nf_stage_audit_subject(subject,tx,g));
 assert(snprintf(statement,sizeof statement,"INSERT INTO admin_audit(actor,action,subject,recorded_at) VALUES('alice','setup_apply_intent','%s',1),('alice','setup_generation_intent','%s',1)",tx,subject)>0);sql(d,statement);
 sqlite3_backup *copy=sqlite3_backup_init(b,"main",d,"main");assert(copy&&sqlite3_backup_step(copy,-1)==SQLITE_DONE&&sqlite3_backup_finish(copy)==SQLITE_OK);
 sql(d,"BEGIN IMMEDIATE");assert(!nf_stage_audit_verify(d,"alice",tx,g));sql(d,"ROLLBACK");
 FILE *f=fopen("db/009_setup_generation_index.sql","r");char buf[1024];assert(f);size_t n=fread(buf,1,sizeof buf-1,f);assert(feof(f)&&!ferror(f)&&!fclose(f));buf[n]=0;sql(d,buf);sql(d,buf);
 assert(scalar(d,"PRAGMA user_version")==5&&scalar(b,"PRAGMA user_version")==5);
 assert(scalar(d,"SELECT count(*) FROM admin_audit")==400002&&scalar(b,"SELECT count(*) FROM admin_audit")==400002);
 assert(scalar(d,"SELECT count(*) FROM pragma_integrity_check WHERE integrity_check='ok'")==1);
 assert(scalar(b,"SELECT count(*) FROM sqlite_master WHERE name='setup_generation_audit_idx'")==0);
 sqlite3_stmt *attach=NULL;assert(sqlite3_prepare_v2(d,"ATTACH DATABASE ?1 AS previous",-1,&attach,NULL)==SQLITE_OK&&sqlite3_bind_text(attach,1,backup,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_step(attach)==SQLITE_DONE&&sqlite3_finalize(attach)==SQLITE_OK);
 assert(scalar(d,"SELECT count(*) FROM (SELECT * FROM main.admin_audit EXCEPT SELECT * FROM previous.admin_audit)")==0);
 assert(scalar(d,"SELECT count(*) FROM (SELECT * FROM previous.admin_audit EXCEPT SELECT * FROM main.admin_audit)")==0);sql(d,"DETACH DATABASE previous");
 /* 009 alone cannot bound the new terminal-outcome query on this large
  * history. Fail closed until the existing 008 index is available too. */
 sql(d,"BEGIN IMMEDIATE");assert(!nf_stage_audit_verify(d,"alice",tx,g));sql(d,"ROLLBACK");
 f=fopen("db/008_setup_audit_index.sql","r");assert(f);n=fread(buf,1,sizeof buf-1,f);assert(feof(f)&&!ferror(f)&&!fclose(f));buf[n]=0;sql(d,buf);
 sql(d,"BEGIN IMMEDIATE");assert(nf_stage_audit_verify(d,"alice",tx,g)&&!nf_stage_audit_verify(d,"alice",tx,other)&&!nf_stage_audit_verify(d,"bob",tx,g));
 assert(nf_stage_audit_subject(subject,tx,other));assert(snprintf(statement,sizeof statement,"INSERT INTO admin_audit(actor,action,subject,recorded_at) VALUES('alice','setup_generation_intent','%s',1)",subject)>0);sql(d,statement);assert(!nf_stage_audit_verify(d,"alice",tx,g));sql(d,"ROLLBACK");
 /* Positive indexed path and both terminal cases share the same budget. */
 const char *outcomes[]={"setup_tx_confirmed","setup_tx_rolledback"};
 for(size_t i=0;i<2;i++){
  sql(d,"BEGIN IMMEDIATE");assert(snprintf(statement,sizeof statement,"INSERT INTO admin_audit(actor,action,subject,recorded_at) VALUES('alice','%s','%s',1)",outcomes[i],tx)>0);sql(d,statement);
  assert(!nf_stage_audit_verify(d,"alice",tx,g));sql(d,"ROLLBACK");
  sql(d,"BEGIN IMMEDIATE");assert(nf_stage_audit_verify(d,"alice",tx,g));sql(d,"ROLLBACK");
 }
 assert(sqlite3_exec(d,"DELETE FROM admin_audit WHERE id=1",NULL,NULL,NULL)==SQLITE_CONSTRAINT);
 assert(sqlite3_close(d)==SQLITE_OK&&sqlite3_close(b)==SQLITE_OK&&!unlink(path)&&!unlink(backup));
 puts("PASS: 400002-row legacy budget rejection, offline backup/index compatibility, dual-index verification, duplicate and terminal replay denial");return 0;
}
