/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "ledger.h"
#include <assert.h>
#include <stdio.h>
#define D(y,m,d) ((nf_date){y,m,d})
static void sql(sqlite3 *db,const char *s){assert(sqlite3_exec(db,s,0,0,0)==SQLITE_OK);}
static void migration(sqlite3 *db,const char *path){
 FILE *f=fopen(path,"rb");assert(f);char b[32768];size_t n=fread(b,1,sizeof b-1,f);
 assert(feof(f)&&!ferror(f));fclose(f);b[n]=0;sql(db,b);
}
static long long scalar(sqlite3 *db,const char *q){
 sqlite3_stmt *s=NULL;assert(sqlite3_prepare_v2(db,q,-1,&s,0)==SQLITE_OK);
 assert(sqlite3_step(s)==SQLITE_ROW);long long v=sqlite3_column_int64(s,0);
 assert(sqlite3_step(s)==SQLITE_DONE);sqlite3_finalize(s);return v;
}
static int eq(nf_date a,nf_date b){return a.year==b.year&&a.month==b.month&&a.day==b.day;}
int main(void){
 sqlite3 *db=NULL;assert(sqlite3_open(":memory:",&db)==SQLITE_OK);
 migration(db,"db/001_initial.sql");migration(db,"db/002_ledger.sql");migration(db,"db/003_admin.sql");
 migration(db,"db/004_auth.sql");migration(db,"db/005_usage.sql");
 sql(db,"INSERT INTO customers(id,name,kind,fee_minor,anchor_day,cycle_end) VALUES(1,'demo','monthly',30000,31,'2027-01-31'),(2,'old','monthly',30000,1,'2026-01-01'); INSERT INTO customers(id,name,kind) VALUES(3,'free','free');");
 nf_ledger_result x;
 nf_date jan=D(2027,1,31),feb=D(2027,2,28),mar=D(2027,3,31);
 assert(nf_ledger_defer(db,1,jan,D(2027,1,29),1,"defer1",&x)==NF_LEDGER_OK&&!x.replayed&&eq(x.end,feb)&&x.balance_minor==30000);
 int64_t first=x.id;
 assert(nf_ledger_defer(db,1,jan,D(2027,1,30),2,"defer1",&x)==NF_LEDGER_OK&&x.replayed&&x.id==first);
 assert(nf_ledger_defer(db,1,jan,D(2027,1,30),2,"stale",&x)==NF_LEDGER_CONFLICT);
 assert(nf_ledger_defer(db,1,feb,D(2027,1,30),2,"defer1",&x)==NF_LEDGER_CONFLICT);
 assert(nf_ledger_defer(db,1,feb,D(2027,1,30),2,"early",&x)==NF_LEDGER_CONFLICT);
 assert(scalar(db,"SELECT count(*) FROM ledger_events")==1);
 nf_ledger_request payment={.customer_id=1,.amount_minor=10000,.today=D(2027,1,30),.recorded_at=2,.key="part",.method="cash",.reference=""};
 assert(nf_ledger_apply(db,&payment,&x)==NF_LEDGER_OK&&x.balance_minor==20000);
 assert(nf_ledger_defer(db,1,feb,D(2027,2,1),3,"early2",&x)==NF_LEDGER_CONFLICT);
 sql(db,"UPDATE customers SET blocked=1 WHERE id=1");
 assert(nf_ledger_defer(db,1,feb,feb,4,"blocked",&x)==NF_LEDGER_INVALID);
 sql(db,"UPDATE customers SET blocked=0,archived=1 WHERE id=1");
 assert(nf_ledger_defer(db,1,feb,feb,4,"archived",&x)==NF_LEDGER_INVALID);
 sql(db,"UPDATE customers SET archived=0 WHERE id=1");
 assert(nf_ledger_defer(db,2,D(2026,1,1),feb,4,"old",&x)==NF_LEDGER_POLICY_REQUIRED);
 assert(nf_ledger_defer(db,3,feb,feb,4,"free",&x)==NF_LEDGER_INVALID);
 assert(nf_ledger_defer(db,1,feb,feb,4,"defer2",&x)==NF_LEDGER_OK&&eq(x.end,mar)&&x.balance_minor==50000);
 assert(scalar(db,"SELECT count(*) FROM ledger_events WHERE substr(payload,1,9)='defer-v1|' AND receipt_minor=0 AND charge_minor=30000")==2);
 assert(scalar(db,"SELECT count(*) FROM payments")==0);
 assert(scalar(db,"SELECT count(*) FROM ledger_events")==3);
 sql(db,"BEGIN IMMEDIATE");
 assert(nf_ledger_defer(db,1,mar,mar,5,"outer",&x)==NF_LEDGER_OK);
 sql(db,"ROLLBACK");
 assert(scalar(db,"SELECT count(*) FROM ledger_events")==3);
 assert(nf_ledger_defer(db,1,mar,mar,5,"outer",&x)==NF_LEDGER_OK&&!x.replayed&&x.balance_minor==80000);
 assert(scalar(db,"PRAGMA user_version")==5);
 assert(sqlite3_close(db)==SQLITE_OK);
 puts("PASS: atomic expected cycle, stable replay, distinct-key rejection, month anchor, blocked/archive and rollback");
 return 0;
}
