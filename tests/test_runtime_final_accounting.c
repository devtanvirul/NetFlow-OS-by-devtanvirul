/* SPDX-License-Identifier: GPL-3.0-or-later */
#define NF_RUNTIME_FW4_READBACK 1
#define main nf_runtime_original_main
#include "../src/runtime.c"
#undef main
#include <assert.h>
static void sql(sqlite3 *d,const char *q){assert(sqlite3_exec(d,q,NULL,NULL,NULL)==SQLITE_OK);}
static int64_t value(sqlite3 *d,const char *q){
 sqlite3_stmt *s=NULL;assert(sqlite3_prepare_v2(d,q,-1,&s,NULL)==SQLITE_OK&&sqlite3_step(s)==SQLITE_ROW);
 int64_t v=sqlite3_column_int64(s,0);assert(sqlite3_finalize(s)==SQLITE_OK);return v;
}
static void marker(int d,const char *name){
 int fd=openat(d,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);assert(fd>=0&&!close(fd));
}
static void scenario(int state,int j,int which){
 service *c=calloc(1,sizeof *c);assert(c);
 c->state_dir=state;c->cache_dir=-1;c->json=malloc(CAP+1);assert(c->json);
 assert(sqlite3_open(":memory:",&c->db)==SQLITE_OK);
 sql(c->db,"PRAGMA user_version=5; CREATE TABLE customers(id INTEGER PRIMARY KEY,down_kbps INTEGER,up_kbps INTEGER); INSERT INTO customers VALUES(1,0,0); CREATE TABLE usage_checkpoints(customer_id INTEGER PRIMARY KEY,generation INTEGER,sampled_at INTEGER,up_bytes INTEGER,down_bytes INTEGER); CREATE TABLE usage_buckets(customer_id INTEGER,period TEXT,bucket_start TEXT,down_bytes INTEGER,up_bytes INTEGER,PRIMARY KEY(customer_id,period,bucket_start));");
 assert(read_inventory(c->db,c->inv,&c->n)&&c->n==1&&layout(c));
 c->gen=1;c->cadence=(nf_accounting_settings){15,60};
 c->buffer=(nf_usage_buffer){.latest=c->latest,.count=1};c->accounting_ready=1;
 int64_t at=time(NULL)-3,ms=mono(NULL);
 nf_sample initial={1,1,at,0,0};
 assert(nf_buffer_sample(&c->buffer,c->db,&initial,1,ms,60000));
 nf_sample pending={1,1,at+1,which?7:0,0};
 assert(nf_buffer_sample(&c->buffer,c->db,&pending,1,ms+1,60000));
 if(which)assert(c->buffer.dirty);
 if(which==1)assert(!flock(j,LOCK_EX|LOCK_NB));
 if(which==2)marker(j,"live.release");
 if(which==3)assert(!fchmod(j,0755));
 if(which==4)sql(c->db,"UPDATE customers SET up_kbps=10 WHERE id=1");
 int denied=which!=5;
 if(denied)assert(guard(NULL));
 int ok=final_accounting(c,denied);
 assert(ok==(which<3));
 assert(!c->buffer.dirty);
 if(which==0){
  assert(c->buffer.latest[0].sampled_at>at+1&&c->buffer.latest[0].up_bytes==0);
 }else{
  assert(c->buffer.latest[0].sampled_at==at+1&&c->buffer.latest[0].up_bytes==7);
  assert(value(c->db,"SELECT up_bytes FROM usage_checkpoints")==7);
  assert(value(c->db,"SELECT up_bytes FROM usage_buckets WHERE period='day'")==7);
 }
 if(which==1)assert(!flock(j,LOCK_UN));
 if(which==2)assert(!unlinkat(j,"live.release",0));
 if(which==3)assert(!fchmod(j,0700));
 assert(sqlite3_close(c->db)==SQLITE_OK);free(c->json);free(c);
}
int main(void){
 umask(077);char tmp[]="/tmp/nf-final-usage-XXXXXX";assert(mkdtemp(tmp));
 int d=open(tmp,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);assert(d>=0);
 marker(d,"tx-recovery-enabled");assert(!mkdirat(d,"uci-journal",0700));
 int j=openat(d,"uci-journal",O_RDONLY|O_DIRECTORY|O_NOFOLLOW);assert(j>=0);
 assert(!flock(j,LOCK_EX));int ready=nf_runtime_ready_publish(j);assert(ready>=0&&!flock(j,LOCK_UN));
 for(int i=0;i<6;i++)scenario(d,j,i);
 close(ready);assert(!unlinkat(j,"watch.ready",0));close(j);
 assert(!unlinkat(d,"uci-journal",AT_REMOVEDIR)&&!unlinkat(d,"tx-recovery-enabled",0));
 close(d);assert(!rmdir(tmp));
 puts("PASS: actual final accounting reads counters only under ready journal lease; busy/release/unsafe/inventory/deny failure preserves buffered SQLite usage");
 return 0;
}
