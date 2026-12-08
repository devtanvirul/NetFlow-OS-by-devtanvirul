#include "ledger.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#define D(y,m,d) ((nf_date){y,m,d})
static void sql(sqlite3 *db,const char *s){char *err=NULL;int rc=sqlite3_exec(db,s,0,0,&err);if(rc!=SQLITE_OK)fprintf(stderr,"%s\n",err);sqlite3_free(err);assert(rc==SQLITE_OK);}
static void migration(sqlite3 *db,const char *path){FILE *f=fopen(path,"rb");assert(f);char buf[16384];size_t n=fread(buf,1,sizeof(buf)-1,f);assert(feof(f)&&!ferror(f));fclose(f);buf[n]=0;sql(db,buf);}
static int64_t count(sqlite3 *db){sqlite3_stmt *s=NULL;assert(sqlite3_prepare_v2(db,"SELECT count(*) FROM ledger_events",-1,&s,0)==SQLITE_OK);assert(sqlite3_step(s)==SQLITE_ROW);int64_t n=sqlite3_column_int64(s,0);sqlite3_finalize(s);return n;}
static nf_ledger_request req(const char *key,int months,int64_t amount){return (nf_ledger_request){.customer_id=1,.amount_minor=amount,.months=months,.today=D(2026,1,30),.key=key,.method=amount?"cash":"",.reference="",.recorded_at=1};}
static int eq(nf_date a,nf_date b){return a.year==b.year&&a.month==b.month&&a.day==b.day;}
static void grace_quote(void){
 sqlite3 *db=NULL;assert(sqlite3_open(":memory:",&db)==SQLITE_OK);
 migration(db,"db/001_initial.sql");migration(db,"db/002_ledger.sql");migration(db,"db/003_admin.sql");migration(db,"db/004_auth.sql");migration(db,"db/005_usage.sql");
 sql(db,"INSERT INTO customers(id,name,kind,fee_minor,anchor_day,cycle_end,extra_days) VALUES(1,'fixture','monthly',50000,31,'2026-01-31',3),(2,'fixture2','monthly',65000,31,'2026-01-31',3);");
 nf_grace_quote q={.payable_minor=-1};nf_ledger_result x;
 assert(nf_ledger_grace_quote(db,1,D(2026,1,31),&q)==NF_LEDGER_INVALID&&q.payable_minor==-1);
 sql(db,"BEGIN");assert(nf_ledger_grace_quote(db,1,D(2026,1,30),&q)==NF_LEDGER_POLICY_REQUIRED&&q.payable_minor==-1);
 assert(nf_ledger_grace_quote(db,1,D(2026,2,3),&q)==NF_LEDGER_POLICY_REQUIRED);
 assert(nf_ledger_grace_quote(db,1,D(2026,1,31),&q)==NF_LEDGER_OK&&q.monthly_minor==50000&&q.posted_balance_minor==0&&q.payable_minor==50000&&eq(q.grace_until,D(2026,2,3))&&eq(q.renewed_end,D(2026,2,28))&&count(db)==0);
 assert(nf_ledger_grace_quote(db,2,D(2026,1,31),&q)==NF_LEDGER_OK&&q.payable_minor==65000);sql(db,"COMMIT");
 assert(nf_ledger_defer(db,1,D(2026,1,31),D(2026,1,31),1,"defer",&x)==NF_LEDGER_OK&&x.balance_minor==50000);
 sql(db,"BEGIN");assert(nf_ledger_grace_quote(db,1,D(2026,2,28),&q)==NF_LEDGER_OK&&q.posted_balance_minor==50000&&q.deferred_minor==50000&&q.unpaid_deferred_periods==1&&q.payable_minor==100000&&count(db)==1);sql(db,"COMMIT");
 nf_ledger_request r=req("partial",0,20000);r.today=D(2026,2,28);assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&x.balance_minor==30000);
 sql(db,"BEGIN");assert(nf_ledger_grace_quote(db,1,r.today,&q)==NF_LEDGER_OK&&q.deferred_minor==30000&&q.payable_minor==80000&&count(db)==2);sql(db,"COMMIT");
 r=req("credit",0,40000);r.today=D(2026,2,28);assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&x.balance_minor==-10000);
 sql(db,"BEGIN");assert(nf_ledger_grace_quote(db,1,r.today,&q)==NF_LEDGER_OK&&q.posted_balance_minor==-10000&&q.deferred_minor==0&&q.payable_minor==40000&&count(db)==3);sql(db,"COMMIT");
 r=req("renew",1,q.payable_minor);r.today=D(2026,2,28);assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&x.balance_minor==0&&eq(x.end,q.renewed_end));
 sql(db,"UPDATE customers SET blocked=1 WHERE id=1; BEGIN");assert(nf_ledger_grace_quote(db,1,D(2026,3,31),&q)==NF_LEDGER_INVALID);sql(db,"COMMIT");
 sql(db,"UPDATE customers SET blocked=0,cycle_end='2026-04-30' WHERE id=1; BEGIN");assert(nf_ledger_grace_quote(db,1,D(2026,4,30),&q)==NF_LEDGER_DB_ERROR);sql(db,"COMMIT");
 assert(sqlite3_close(db)==SQLITE_OK);puts("grace quote: fee, debt, deferred subset, partial payment, credit, boundaries, isolation and no-write assertions passed");
}
int main(void){grace_quote();sqlite3 *db=NULL;assert(sqlite3_open(":memory:",&db)==SQLITE_OK);migration(db,"db/001_initial.sql");migration(db,"db/002_ledger.sql");
 sql(db,"INSERT INTO customers(id,name,kind,fee_minor,anchor_day,cycle_end) VALUES(1,'demo','monthly',30000,31,'2026-01-31'),(2,'demo2','monthly',30000,31,'2026-01-31'); INSERT INTO customers(id,name,kind) VALUES(3,'free','free');");
 nf_ledger_result x;nf_ledger_request r=req("r1",1,30000);
 assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&x.balance_minor==0&&eq(x.end,D(2026,2,28))&&!x.replayed);
 int64_t first=x.id;
 assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&x.replayed&&x.id==first&&count(db)==1);
 r.amount_minor++;assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_CONFLICT&&count(db)==1);
 r=req("r2",2,20000);assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&x.balance_minor==40000&&eq(x.end,D(2026,4,30)));
 r=req("r3",0,50000);r.method="bkash";r.reference="DEMO1";assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&x.balance_minor==-10000);int64_t receipt=x.id;
 r=req("dup",0,50000);r.customer_id=2;r.method="bkash";r.reference="demo1";assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_CONFLICT&&count(db)==3);
 r=req("old-undo",0,0);r.undo_id=first;assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_CONFLICT);
 r=req("undo",0,0);r.undo_id=receipt;assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&x.balance_minor==40000&&eq(x.end,D(2026,4,30)));
 assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&x.replayed&&count(db)==4);
 r=req("again",0,0);r.undo_id=receipt;assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_CONFLICT);
 r=req("overdue",1,30000);r.today=D(2026,8,10);assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_POLICY_REQUIRED&&count(db)==4);
 r.policy=NF_OVERDUE_SKIP;assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&eq(x.end,D(2026,8,31))&&x.balance_minor==40000);int64_t renewal=x.id;
 r=req("undo-renew",0,0);r.undo_id=renewal;assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&eq(x.end,D(2026,4,30))&&x.balance_minor==40000);
 r=req("carry",1,30000);r.today=D(2026,8,10);r.policy=NF_OVERDUE_CARRY;assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&eq(x.end,D(2026,5,31)));
 r=req("free",1,30000);r.customer_id=3;assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_INVALID);
 r=req("bad",0,-1);assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_INVALID);
 r=req("due",1,0);assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&x.balance_minor==70000);
 sql(db,"CREATE TRIGGER fail_update BEFORE UPDATE ON customers BEGIN SELECT RAISE(ABORT,'test rollback'); END;");
 int64_t n=count(db);r=req("rollback",1,30000);assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_DB_ERROR&&count(db)==n&&sqlite3_get_autocommit(db));
 sql(db,"DROP TRIGGER fail_update;");assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&count(db)==n+1);
 assert(sqlite3_exec(db,"DELETE FROM ledger_events",0,0,0)==SQLITE_CONSTRAINT);
 assert(sqlite3_close(db)==SQLITE_OK);puts("ledger integration assertions passed");return 0;
}
