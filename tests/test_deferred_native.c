/* SPDX-License-Identifier: GPL-3.0-or-later
 * Off-router integration: zero-receipt renewal and observed MAC policy.
 * No actual network interface, customer record or live router.
 */
#include "ledger.h"
#include "network.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define DEC6 INT64_C(1796493600)
#define JAN6 (DEC6+INT64_C(31)*86400)
#define FEB6 (JAN6+INT64_C(31)*86400)
#define D(y,m,d) ((nf_date){y,m,d})
static void sql(sqlite3 *db,const char *s){
 char *err=NULL;int rc=sqlite3_exec(db,s,NULL,NULL,&err);
 if(rc!=SQLITE_OK)fprintf(stderr,"%s\n",err);
 sqlite3_free(err);assert(rc==SQLITE_OK);
}
static void migration(sqlite3 *db,const char *path){
 FILE *f=fopen(path,"rb");assert(f);char buf[32768];size_t n=fread(buf,1,sizeof buf-1,f);
 assert(feof(f)&&!ferror(f));fclose(f);buf[n]=0;sql(db,buf);
}
static int64_t scalar(sqlite3 *db,const char *q){
 sqlite3_stmt *s=NULL;assert(sqlite3_prepare_v2(db,q,-1,&s,NULL)==SQLITE_OK);
 assert(sqlite3_step(s)==SQLITE_ROW);int64_t v=sqlite3_column_int64(s,0);
 assert(sqlite3_step(s)==SQLITE_DONE);sqlite3_finalize(s);return v;
}
static int observe(const char *peer,char mac[18],void *ctx){
 if(strcmp(peer,"192.0.2.2")&&strcmp(peer,"192.0.2.3"))return 0;
 memcpy(mac,ctx,18);return 1;
}
static nf_net_state portal(sqlite3 *db,const char *peer,int64_t now){
 return nf_portal(db,observe,(void*)"02:00:00:00:00:01",peer,0,now);
}
static int replace(const nf_grant *grants,size_t count,void *ctx){
 size_t *n=ctx;*n=count;
 if(count){assert(count==1);assert(!strcmp(grants[0].mac,"02:00:00:00:00:01"));
 assert(grants[0].customer_id==1&&grants[0].down_kbps==20000&&grants[0].up_kbps==10000);}
 return 1;
}
static void grants(sqlite3 *db,int64_t now,size_t expected){
 size_t n=99;assert(nf_reconcile(db,now,replace,&n)&&n==expected);
}
static nf_ledger_request request(const char *key,int months,int64_t amount,nf_date today,int64_t now){
 return (nf_ledger_request){.customer_id=1,.amount_minor=amount,.months=months,.today=today,
  .key=key,.method=amount?"cash":"",.reference="",.recorded_at=now};
}
static void end_is(nf_ledger_result x,int y,int m,int d){
 assert(x.end.year==y&&x.end.month==m&&x.end.day==d);
}
int main(void){
 sqlite3 *db=NULL;assert(sqlite3_open(":memory:",&db)==SQLITE_OK);
 migration(db,"db/001_initial.sql");migration(db,"db/002_ledger.sql");migration(db,"db/003_admin.sql");
 migration(db,"db/004_auth.sql");migration(db,"db/005_usage.sql");
 sql(db,"INSERT INTO customers(id,name,kind,fee_minor,anchor_day,cycle_end,down_kbps,up_kbps) VALUES(1,'synthetic','monthly',30000,6,'2026-12-06',20000,10000); INSERT INTO devices VALUES('02:00:00:00:00:01',1,'approved');");
 assert(portal(db,"192.0.2.2",DEC6)==NF_NET_EXPIRED);grants(db,DEC6,0);
 nf_ledger_request r=request("defer1",1,0,D(2026,12,6),DEC6);
 nf_ledger_result x;
 assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&!x.replayed&&x.balance_minor==30000);end_is(x,2027,1,6);
 assert(portal(db,"192.0.2.2",DEC6)==NF_NET_ACTIVE);grants(db,DEC6,1);
 assert(portal(db,"192.0.2.3",DEC6)==NF_NET_ACTIVE);
 assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&x.replayed&&x.balance_minor==30000);
 assert(scalar(db,"SELECT count(*) FROM ledger_events")==1);
 assert(scalar(db,"SELECT count(*) FROM ledger_events WHERE charge_minor=30000 AND receipt_minor=0 AND method='' AND kind='renew'")==1);
 assert(scalar(db,"SELECT count(*) FROM payments")==0);
 puts("PASS: zero receipt deferral, replay and MAC policy after peer address change");
 assert(portal(db,"192.0.2.2",JAN6-1)==NF_NET_ACTIVE);
 assert(portal(db,"192.0.2.2",JAN6)==NF_NET_EXPIRED);grants(db,JAN6,0);
 r=request("defer2",1,0,D(2027,1,6),JAN6);
 assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&x.balance_minor==60000);end_is(x,2027,2,6);
 assert(portal(db,"192.0.2.2",JAN6)==NF_NET_ACTIVE);grants(db,JAN6,1);
 sql(db,"UPDATE customers SET blocked=1 WHERE id=1");
 assert(portal(db,"192.0.2.2",JAN6)==NF_NET_BLOCKED);grants(db,JAN6,0);
 assert(scalar(db,"SELECT balance_after FROM ledger_events ORDER BY id DESC LIMIT 1")==60000);
 sql(db,"UPDATE customers SET blocked=0 WHERE id=1");
 assert(portal(db,"192.0.2.2",JAN6)==NF_NET_ACTIVE);grants(db,JAN6,1);
 r=request("partial",0,10000,D(2027,1,6),JAN6);
 assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&x.balance_minor==50000);end_is(x,2027,2,6);
 r=request("settle",0,50000,D(2027,1,6),JAN6);
 assert(nf_ledger_apply(db,&r,&x)==NF_LEDGER_OK&&x.balance_minor==0);end_is(x,2027,2,6);
 assert(scalar(db,"SELECT sum(charge_minor) FROM ledger_events")==60000);
 assert(scalar(db,"SELECT sum(receipt_minor) FROM ledger_events")==60000);
 assert(scalar(db,"SELECT count(*) FROM ledger_events WHERE receipt_minor>0")==2);
 assert(portal(db,"192.0.2.2",FEB6)==NF_NET_EXPIRED);grants(db,FEB6,0);
 assert(scalar(db,"PRAGMA user_version")==5);
 assert(sqlite3_close(db)==SQLITE_OK);
 puts("PASS: two deferred months, partial/full settlement, admin block, expiry and schema v5");
 return 0;
}
