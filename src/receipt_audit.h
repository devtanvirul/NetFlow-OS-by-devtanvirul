/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_RECEIPT_AUDIT_H
#define NF_RECEIPT_AUDIT_H
#include "config_journal.h"
#include <sqlite3.h>
#include <string.h>
/* Caller owns an exclusively used SQLite connection, opened read-write
 * against a validated private database. Caller holds journal lock and
 * keeps the guard closed. No schema changes. This function owns the busy
 * timeout/progress handler, uses synchronous FULL, and never acknowledges
 * the filesystem receipt before durable SQLite commit. Strict review mode
 * rejects confirmed receipts without a unique initiating intent; rollback
 * without intent is still recorded as system:watchdog. No guard-open. */
static inline int nf_receipt_audit_budget(void *ctx){
 unsigned *remaining=ctx;
 return --*remaining==0;
}
/* Reconcile the bounded filesystem receipt with SQLite, exactly once.
 * This is a terminal configuration decision, not an HTTP request outcome.
 * Never infer success from an intent alone or expose the session digest.
 * Caller holds exclusive journal lock; DB acquisition is bounded. */
static inline int nf_receipt_audit_reconcile_checked(sqlite3 *db,int j,int64_t wall,int strict,nf_reload_fn before_ack,void *ctx){
 char id[65];int result=nf_live_receipt(j,id);
 if(result==0)return 1;
 if(result<0||!db||!sqlite3_get_autocommit(db)||(strict!=0&&strict!=1))return 0;
 sqlite3_stmt *s=NULL;int ok=0;
 const char *action=result==1?"setup_tx_confirmed":"setup_tx_rolledback";
 if(wall<1577836800)return 0;
 if(sqlite3_busy_timeout(db,500)!=SQLITE_OK)return 0;
 if(sqlite3_exec(db,"PRAGMA synchronous=FULL; BEGIN IMMEDIATE",NULL,NULL,NULL)!=SQLITE_OK)goto done;
 /* One shared instruction budget covers lookup and insert. The partial
  * covering index serves fresh v5 databases; legacy scans fail closed.
  * At most one initiating intent and one matching terminal row are legal. */
 unsigned budget=1000;
 sqlite3_progress_handler(db,1000,nf_receipt_audit_budget,&budget);
 char actor[65]="system:watchdog",terminal_actor[65]={0};
 int intents=0,terminals=0,rc;
 if(sqlite3_prepare_v2(db,"SELECT action,actor FROM admin_audit WHERE subject=?1 AND action IN ('setup_apply_intent','setup_tx_confirmed','setup_tx_rolledback') LIMIT 3",-1,&s,NULL)!=SQLITE_OK||
    sqlite3_bind_text(s,1,id,-1,SQLITE_TRANSIENT)!=SQLITE_OK)goto done;
 while((rc=sqlite3_step(s))==SQLITE_ROW){
  const char *a=(const char*)sqlite3_column_text(s,0),*who=(const char*)sqlite3_column_text(s,1);
  int n=sqlite3_column_bytes(s,1);
  if(!a||!who||n<1||n>64||strlen(who)!=(size_t)n)goto done;
  if(!strcmp(a,"setup_apply_intent")){
   if(++intents!=1)goto done;
   memcpy(actor,who,(size_t)n+1);
  }else{
   if(strcmp(a,action)||++terminals!=1)goto done;
   memcpy(terminal_actor,who,(size_t)n+1);
  }
 }
 if(rc!=SQLITE_DONE||(strict&&result==1&&intents!=1)||(terminals&&strcmp(actor,terminal_actor)))goto done;
 sqlite3_finalize(s);s=NULL;
 if(!terminals){
  if(sqlite3_prepare_v2(db,"INSERT INTO admin_audit(actor,action,subject,recorded_at) VALUES(?1,?2,?3,?4)",-1,&s,NULL)!=SQLITE_OK||
     sqlite3_bind_text(s,1,actor,-1,SQLITE_TRANSIENT)!=SQLITE_OK||
     sqlite3_bind_text(s,2,action,-1,SQLITE_STATIC)!=SQLITE_OK||
     sqlite3_bind_text(s,3,id,-1,SQLITE_TRANSIENT)!=SQLITE_OK||
     sqlite3_bind_int64(s,4,wall)!=SQLITE_OK||sqlite3_step(s)!=SQLITE_DONE)goto done;
 }
 sqlite3_finalize(s);s=NULL;
 sqlite3_progress_handler(db,0,NULL,NULL);
 if(sqlite3_exec(db,"COMMIT",NULL,NULL,NULL)!=SQLITE_OK)goto done;
 /* DB row is already durable. A failed final check leaves the receipt
  * for an idempotent retry; do not erase the decision marker. */
 ok=(!before_ack||before_ack(ctx)==1)&&nf_live_receipt_ack(j,id,result);
 done:
 sqlite3_finalize(s);sqlite3_progress_handler(db,0,NULL,NULL);
 if(!sqlite3_get_autocommit(db))sqlite3_exec(db,"ROLLBACK",NULL,NULL,NULL);
 return ok;
}
static inline int nf_receipt_audit_reconcile(sqlite3 *db,int j,int64_t wall,int strict){
 return nf_receipt_audit_reconcile_checked(db,j,wall,strict,NULL,NULL);
}
#endif
