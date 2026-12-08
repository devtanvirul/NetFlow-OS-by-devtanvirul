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
 nf_deferred_summary d;
 assert(nf_ledger_deferred_summary(db,1,&d)==NF_LEDGER_OK&&d.unpaid_periods==3&&d.partial_periods==1&&d.unpaid_minor==80000&&d.balance_minor==80000);
 nf_ledger_request pay={.customer_id=1,.amount_minor=35000,.today=mar,.recorded_at=6,.key="settle",.method="cash",.reference=""};
 assert(nf_ledger_apply(db,&pay,&x)==NF_LEDGER_OK&&x.balance_minor==45000);
 int64_t paid=x.id;
 assert(nf_ledger_deferred_summary(db,1,&d)==NF_LEDGER_OK&&d.unpaid_periods==2&&d.partial_periods==1&&d.unpaid_minor==45000);
 nf_ledger_request undo={.customer_id=1,.undo_id=paid,.today=mar,.recorded_at=7,.key="reversepay",.method="",.reference=""};
 assert(nf_ledger_apply(db,&undo,&x)==NF_LEDGER_OK&&x.balance_minor==80000);
 assert(nf_ledger_deferred_summary(db,1,&d)==NF_LEDGER_OK&&d.unpaid_periods==3&&d.unpaid_minor==80000);
 pay.amount_minor=90000;pay.key="credit";
 assert(nf_ledger_apply(db,&pay,&x)==NF_LEDGER_OK&&x.balance_minor==-10000);
 assert(nf_ledger_deferred_summary(db,1,&d)==NF_LEDGER_OK&&d.unpaid_periods==0&&d.unpaid_minor==0&&d.balance_minor==-10000);
 nf_date apr=D(2027,4,30);
 assert(nf_ledger_defer(db,1,apr,apr,8,"credit-defer",&x)==NF_LEDGER_OK&&x.balance_minor==20000);
 assert(nf_ledger_deferred_summary(db,1,&d)==NF_LEDGER_OK&&d.unpaid_periods==1&&d.partial_periods==1&&d.unpaid_minor==20000);
 undo.undo_id=x.id;undo.key="reverse-defer";undo.today=apr;
 assert(nf_ledger_apply(db,&undo,&x)==NF_LEDGER_OK&&x.balance_minor==-10000);
 assert(nf_ledger_deferred_summary(db,1,&d)==NF_LEDGER_OK&&d.unpaid_periods==0&&d.balance_minor==-10000);
 /* Ordinary charges consume FIFO receipts but never count as deferred months. */
 nf_ledger_request renew={.customer_id=1,.months=1,.today=apr,.recorded_at=9,.key="ordinary",.method="",.reference=""};
 assert(nf_ledger_apply(db,&renew,&x)==NF_LEDGER_OK&&x.balance_minor==20000);
 assert(nf_ledger_deferred_summary(db,1,&d)==NF_LEDGER_OK&&d.unpaid_periods==0&&d.balance_minor==20000);
 nf_date may=D(2027,5,31);
 assert(nf_ledger_defer(db,1,may,may,10,"after-ordinary",&x)==NF_LEDGER_OK&&x.balance_minor==50000);
 pay.amount_minor=25000;pay.key="fifo";pay.today=may;
 assert(nf_ledger_apply(db,&pay,&x)==NF_LEDGER_OK&&x.balance_minor==25000);
 assert(nf_ledger_deferred_summary(db,1,&d)==NF_LEDGER_OK&&d.unpaid_periods==1&&d.partial_periods==1&&d.unpaid_minor==25000);
 /* Bound history without silently accepting an incomplete scan. */
 sql(db,"INSERT INTO customers(id,name,kind,fee_minor,anchor_day,cycle_end) VALUES(4,'large','monthly',30000,31,'2027-01-31');"
 "WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<4097) "
 "INSERT INTO ledger_events(customer_id,request_key,payload,kind,recorded_at,charge_minor,receipt_minor,method,balance_before,balance_after,end_before,end_after) "
 "SELECT 4,'hist-'||n,'legacy','payment',n,0,1,'cash',1-n,-n,'2027-01-31','2027-01-31' FROM seq;");
 assert(nf_ledger_deferred_summary(db,4,&d)==NF_LEDGER_DB_ERROR&&d.unpaid_minor==25000);
 assert(nf_ledger_defer(db,4,jan,D(2027,1,30),11,"bounded",&x)==NF_LEDGER_DB_ERROR);
 assert(scalar(db,"SELECT count(*) FROM ledger_events WHERE customer_id=4")==4097);
 assert(scalar(db,"PRAGMA user_version")==5);
 puts("PASS: FIFO deferred-period allocation, partial/full settlement, credit, ordinary debt, reversal and bounded history");
 assert(sqlite3_close(db)==SQLITE_OK);
 puts("PASS: atomic expected cycle, stable replay, distinct-key rejection, month anchor, blocked/archive and rollback");
 return 0;
}
