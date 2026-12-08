#ifndef NF_STAGE_AUDIT_H
#define NF_STAGE_AUDIT_H
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
#define NF_STAGE_AUDIT_SUBJECT 130
static inline int nf_stage_audit_id(const char *s){return s&&strlen(s)==64&&strspn(s,"0123456789abcdef")==64;}
static inline int nf_stage_audit_subject(char out[NF_STAGE_AUDIT_SUBJECT],const char *tx,const char *generation){
 return nf_stage_audit_id(tx)&&nf_stage_audit_id(generation)&&snprintf(out,NF_STAGE_AUDIT_SUBJECT,"%s:%s",tx,generation)==129;
}
static inline int nf_stage_audit_budget(void *ctx){unsigned *remaining=ctx;return --*remaining==0;}
/* Exactly one initiating intent and no terminal decision may authorize
 * publication. Use the existing outcome index (008); any second row,
 * including a terminal row from a different actor, consumes the ID. */
static inline int nf_stage_audit_unfinished(sqlite3 *db,const char *subject,const char *actor){
 sqlite3_stmt *s=NULL;int ok=0;
 if(sqlite3_prepare_v2(db,"SELECT action,actor FROM admin_audit WHERE subject=?1 AND action IN ('setup_apply_intent','setup_tx_confirmed','setup_tx_rolledback') LIMIT 2",-1,&s,NULL)==SQLITE_OK&&
    sqlite3_bind_text(s,1,subject,-1,SQLITE_TRANSIENT)==SQLITE_OK&&sqlite3_step(s)==SQLITE_ROW){
  const unsigned char *action=sqlite3_column_text(s,0),*a=sqlite3_column_text(s,1);
  int n=sqlite3_column_bytes(s,1);
  ok=action&&sqlite3_column_bytes(s,0)==18&&!memcmp(action,"setup_apply_intent",18)&&
     a&&n==(int)strlen(actor)&&!memcmp(a,actor,(size_t)n)&&sqlite3_step(s)==SQLITE_DONE;
 }
 sqlite3_finalize(s);return ok;
}
static inline int nf_stage_audit_binding(sqlite3 *db,const char *subject,const char *actor){
 sqlite3_stmt *s=NULL;int ok=0;
 if(sqlite3_prepare_v2(db,"SELECT actor,subject FROM admin_audit WHERE action IN ('setup_apply_intent','setup_generation_intent') AND action='setup_generation_intent' AND substr(subject,1,65)=substr(?1,1,65) LIMIT 2",-1,&s,NULL)==SQLITE_OK&&
    sqlite3_bind_text(s,1,subject,-1,SQLITE_TRANSIENT)==SQLITE_OK&&sqlite3_step(s)==SQLITE_ROW){
  const unsigned char *a=sqlite3_column_text(s,0),*v=sqlite3_column_text(s,1);int n=sqlite3_column_bytes(s,0),m=sqlite3_column_bytes(s,1);
  ok=a&&v&&n==(int)strlen(actor)&&m==129&&!memcmp(a,actor,(size_t)n)&&!memcmp(v,subject,129)&&sqlite3_step(s)==SQLITE_DONE;
 }
 sqlite3_finalize(s);return ok;
}
/* Caller holds the authenticated session's SQLite writer reservation.
 * Both immutable intent rows must have the same authenticated actor.
 * A terminal decision prohibits reuse of the transaction ID.
 * Bound work even on a legacy v5 database without a suitable index. */
static inline int nf_stage_audit_verify(sqlite3 *db,const char *actor,const char *tx,const char *generation){
 char subject[NF_STAGE_AUDIT_SUBJECT];
 if(!db||sqlite3_get_autocommit(db)||!actor||!strlen(actor)||strlen(actor)>64||!nf_stage_audit_subject(subject,tx,generation))return 0;
 unsigned budget=1000;sqlite3_progress_handler(db,1000,nf_stage_audit_budget,&budget);
 int ok=nf_stage_audit_unfinished(db,tx,actor)&&nf_stage_audit_binding(db,subject,actor);
 sqlite3_progress_handler(db,0,NULL,NULL);return ok;
}
#endif
