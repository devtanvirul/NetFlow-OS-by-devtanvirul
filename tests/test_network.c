#include "network.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#define NOW INT64_C(1796493600) /* 2026-12-06 00:00 Dhaka */
static void sql(sqlite3 *db,const char *s){assert(sqlite3_exec(db,s,0,0,0)==SQLITE_OK);}
static void migration(sqlite3 *db,const char *path){FILE *f=fopen(path,"rb");assert(f);char b[16384];size_t n=fread(b,1,sizeof b-1,f);assert(feof(f)&&!ferror(f));fclose(f);b[n]=0;sql(db,b);}
static int observe(const char *peer,char mac[18],void *ctx){if(strcmp(peer,"192.0.2.2"))return 0;if(!ctx)return -1;memcpy(mac,ctx,18);return 1;}
static nf_net_state portal(sqlite3 *db,const char *mac,int request){return nf_portal(db,observe,(void*)mac,"192.0.2.2",request,NOW);}
typedef struct{nf_grant g[16];size_t n;int fail,calls;} sink;
static int replace(const nf_grant *g,size_t n,void *p){sink *s=p;s->calls++;if(n&&s->fail)return 0;assert(n<=16);s->n=n;if(n)memcpy(s->g,g,n*sizeof *g);return 1;}
int main(void){sqlite3 *db=NULL;assert(sqlite3_open(":memory:",&db)==SQLITE_OK);
 migration(db,"db/001_initial.sql");migration(db,"db/002_ledger.sql");migration(db,"db/003_admin.sql");migration(db,"db/004_auth.sql");migration(db,"db/005_usage.sql");
 char mac[18];assert(nf_mac_normalize("04:00:00:00:00:AA",mac)&&!strcmp(mac,"04:00:00:00:00:aa"));assert(!nf_mac_normalize("ff:ff:ff:ff:ff:ff",mac));assert(!nf_mac_normalize("00:00:00:00:00:00",mac));assert(!nf_mac_normalize("01:00:00:00:00:00",mac));
 assert(nf_portal(db,observe,(void*)"04:00:00:00:00:aa","192.0.2.3",1,NOW)==NF_NET_UNKNOWN);assert(portal(db,NULL,1)==NF_NET_ERROR);
 char observed[18];assert(nf_portal_observed(db,observe,(void*)"04:00:00:00:00:aa","192.0.2.2",0,NOW,NULL,observed)==NF_NET_UNKNOWN&&!strcmp(observed,"04:00:00:00:00:aa"));
 assert(nf_portal_observed(db,observe,(void*)"02:00:00:00:00:ab","192.0.2.2",1,NOW,NULL,observed)==NF_NET_RANDOM_MAC&&!observed[0]);
 assert(portal(db,"04:00:00:00:00:aa",0)==NF_NET_UNKNOWN);assert(portal(db,"04:00:00:00:00:aa",1)==NF_NET_PENDING);assert(portal(db,"04:00:00:00:00:AA",1)==NF_NET_PENDING);
 sql(db,"INSERT INTO customers(id,name,kind,down_kbps,up_kbps) VALUES(1,'free','free',1000,500); UPDATE devices SET customer_id=1,state='approved';");
 assert(portal(db,"04:00:00:00:00:aa",1)==NF_NET_FREE);
 sql(db,"INSERT INTO customers(id,name,kind,anchor_day,cycle_end,extra_days) VALUES(2,'active','monthly',6,'2026-12-06',1),(3,'expired','monthly',6,'2026-12-06',0),(4,'blocked','monthly',6,'2027-01-06',0),(5,'archived','monthly',6,'2027-01-06',0); UPDATE customers SET blocked=1 WHERE id=4; UPDATE customers SET archived=1 WHERE id=5; INSERT INTO devices VALUES('02:00:00:00:00:01',2,'approved'),('02:00:00:00:00:02',3,'approved'),('02:00:00:00:00:03',4,'approved'),('02:00:00:00:00:04',5,'approved'),('02:00:00:00:00:05',1,'blocked'),('02:00:00:00:00:06',NULL,'pending');");
 assert(portal(db,"02:00:00:00:00:01",0)==NF_NET_ACTIVE);assert(portal(db,"02:00:00:00:00:02",1)==NF_NET_EXPIRED);assert(portal(db,"02:00:00:00:00:03",1)==NF_NET_BLOCKED);assert(portal(db,"02:00:00:00:00:04",1)==NF_NET_BLOCKED);assert(portal(db,"02:00:00:00:00:05",1)==NF_NET_BLOCKED);
 nf_date cutoff={0};assert(nf_portal_info(db,observe,(void*)"02:00:00:00:00:01","192.0.2.2",0,NOW,&cutoff)==NF_NET_ACTIVE&&cutoff.year==2026&&cutoff.month==12&&cutoff.day==7);
 assert(nf_portal_info(db,observe,(void*)"02:00:00:00:00:01","192.0.2.2",0,NOW-86400,&cutoff)==NF_NET_ACTIVE&&!cutoff.year);
 assert(nf_portal_info(db,observe,(void*)"02:00:00:00:00:01","192.0.2.2",0,NOW+86400,&cutoff)==NF_NET_EXPIRED&&!cutoff.year);
 assert(nf_portal_info(db,observe,(void*)"02:00:00:00:00:03","192.0.2.2",0,NOW,&cutoff)==NF_NET_BLOCKED&&!cutoff.year);
 sink s={0};assert(nf_reconcile(db,NOW,replace,&s)&&s.n==2);assert(s.g[0].customer_id==2&&s.g[1].customer_id==1&&s.g[1].down_kbps==1000&&s.g[1].up_kbps==500&&s.g[0].lease_seconds==30);
 assert(nf_reconcile(db,NOW+86399,replace,&s)&&s.n==2&&s.g[0].lease_seconds==1);
 assert(nf_reconcile(db,NOW+86400,replace,&s)&&s.n==1&&s.g[0].customer_id==1);
 sql(db,"UPDATE customers SET blocked=1 WHERE id=1");assert(nf_reconcile(db,NOW,replace,&s)&&s.n==1&&s.g[0].customer_id==2);
 s.fail=1;assert(!nf_reconcile(db,NOW,replace,&s)&&s.n==0);s.fail=0;
 sql(db,"UPDATE customers SET cycle_end='bad' WHERE id=2");assert(!nf_reconcile(db,NOW,replace,&s)&&s.n==0);assert(portal(db,"02:00:00:00:00:01",0)==NF_NET_ERROR);
 assert(!nf_reconcile(db,0,replace,&s)&&s.n==0);assert(nf_portal(db,observe,(void*)"04:00:00:00:00:bb","192.0.2.2",1,0)==NF_NET_ERROR);
 sql(db,"WITH RECURSIVE nums(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM nums WHERE x<1024) INSERT INTO devices(mac,state) SELECT printf('02:01:00:00:%02x:%02x',x/256,x%256),'pending' FROM nums;");assert(portal(db,"04:00:00:00:00:bb",1)==NF_NET_UNKNOWN);
 assert(nf_kernel_resolve("127.0.0.1",mac,NULL)==0);assert(nf_kernel_resolve("::1",mac,NULL)==0);assert(nf_kernel_resolve("not-an-address",mac,NULL)==0);
 assert(sqlite3_close(db)==SQLITE_OK);puts("network policy and reconciliation assertions passed");return 0;}
