#define _GNU_SOURCE
#include "stage_audit.h"
#include <assert.h>
#include <stdlib.h>
static void sql(sqlite3 *d,const char *s){assert(sqlite3_exec(d,s,NULL,NULL,NULL)==SQLITE_OK);}
static void row(sqlite3 *d,const char *actor,const char *action,const char *subject){sqlite3_stmt *s=NULL;assert(sqlite3_prepare_v2(d,"INSERT INTO admin_audit(actor,action,subject,recorded_at) VALUES(?1,?2,?3,1)",-1,&s,NULL)==SQLITE_OK);assert(sqlite3_bind_text(s,1,actor,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_bind_text(s,2,action,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_bind_text(s,3,subject,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_step(s)==SQLITE_DONE);assert(sqlite3_finalize(s)==SQLITE_OK);}
int main(void){
 sqlite3 *d=NULL;assert(sqlite3_open(":memory:",&d)==SQLITE_OK);
 sql(d,"CREATE TABLE admin_audit(id INTEGER PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,subject TEXT NOT NULL,recorded_at INTEGER NOT NULL);CREATE TRIGGER audit_no_update BEFORE UPDATE ON admin_audit BEGIN SELECT RAISE(ABORT,'immutable audit');END;CREATE TRIGGER audit_no_delete BEFORE DELETE ON admin_audit BEGIN SELECT RAISE(ABORT,'immutable audit');END;");
 char tx[65],g[65],h[65],subject[NF_STAGE_AUDIT_SUBJECT];memset(tx,'a',64);tx[64]=0;memset(g,'1',64);g[64]=0;memset(h,'2',64);h[64]=0;
 assert(nf_stage_audit_subject(subject,tx,g)&&!nf_stage_audit_subject(subject,tx,"invalid"));
 sql(d,"BEGIN IMMEDIATE");row(d,"alice","setup_apply_intent",tx);assert(!nf_stage_audit_verify(d,"alice",tx,g));row(d,"alice","setup_generation_intent",subject);assert(nf_stage_audit_verify(d,"alice",tx,g));sql(d,"ROLLBACK");
 sql(d,"BEGIN IMMEDIATE");assert(!nf_stage_audit_verify(d,"alice",tx,g));row(d,"alice","setup_apply_intent",tx);row(d,"alice","setup_generation_intent",subject);sql(d,"COMMIT");
 assert(!nf_stage_audit_verify(d,"alice",tx,g));sql(d,"BEGIN IMMEDIATE");assert(nf_stage_audit_verify(d,"alice",tx,g));assert(!nf_stage_audit_verify(d,"bob",tx,g)&&!nf_stage_audit_verify(d,"alice",tx,h));row(d,"alice","setup_generation_intent",subject);assert(!nf_stage_audit_verify(d,"alice",tx,g));sql(d,"ROLLBACK");
 sql(d,"BEGIN IMMEDIATE");assert(nf_stage_audit_subject(subject,tx,h));row(d,"alice","setup_generation_intent",subject);assert(!nf_stage_audit_verify(d,"alice",tx,g)&&!nf_stage_audit_verify(d,"alice",tx,h));sql(d,"ROLLBACK");
 sql(d,"BEGIN IMMEDIATE");row(d,"bob","setup_apply_intent",tx);assert(!nf_stage_audit_verify(d,"alice",tx,g));sql(d,"ROLLBACK");
 /* A terminal outcome consumes an intent even after receipt acknowledgement.
  * The actor must not matter: no terminal ID can authorize a new apply. */
 const char *outcomes[]={"setup_tx_confirmed","setup_tx_rolledback"};
 const char *actors[]={"alice","bob","system:watchdog"};
 for(size_t i=0;i<2;i++)for(size_t k=0;k<3;k++){
  sql(d,"BEGIN IMMEDIATE");row(d,actors[k],outcomes[i],tx);
  assert(!nf_stage_audit_verify(d,"alice",tx,g));sql(d,"ROLLBACK");
  sql(d,"BEGIN IMMEDIATE");assert(nf_stage_audit_verify(d,"alice",tx,g));sql(d,"ROLLBACK");
 }
 assert(sqlite3_close(d)==SQLITE_OK);puts("PASS: immutable intent association, rollback, missing/duplicate/other-actor and stale generation and terminal replay rejection");return 0;
}
