#include "usage.h"
#include <time.h>
#include <stdio.h>
#include <string.h>
#define MAX_COUNTER INT64_C(9000000000000000)
static int exec(sqlite3 *db,const char *sql){return sqlite3_exec(db,sql,0,0,0)==SQLITE_OK;}
/* Attribute deltas to sample-end civil day, ISO Monday week, month and year.
 * A sampling interval crossing a boundary is not split. */
static int keys(int64_t now,char k[4][11]){
 if(now<1577836800||now>253402214399LL)return 0;
 time_t t=(time_t)(now+21600);if((int64_t)t!=now+21600)return 0;
 struct tm *p=gmtime(&t);if(!p)return 0;struct tm d=*p;
 if(strftime(k[0],11,"%Y-%m-%d",&d)!=10||strftime(k[2],11,"%Y-%m-01",&d)!=10||strftime(k[3],11,"%Y-01-01",&d)!=10)return 0;
 t-=(d.tm_wday+6)%7*86400;p=gmtime(&t);return p&&strftime(k[1],11,"%Y-%m-%d",p)==10;
}
#define Q(q) do {sqlite3_finalize(st);st=NULL;if(sqlite3_prepare_v2(db,q,-1,&st,0)!=SQLITE_OK)goto done;}while(0)
#define I(i,v) do {if(sqlite3_bind_int64(st,i,v)!=SQLITE_OK)goto done;}while(0)
#define T(i,v) do {if(sqlite3_bind_text(st,i,v,-1,SQLITE_TRANSIENT)!=SQLITE_OK)goto done;}while(0)
#define STEP do {if(sqlite3_step(st)!=SQLITE_DONE)goto done;}while(0)
static int checkpoint(sqlite3 *db,const nf_sample *s){
 char k[4][11];if(!db||!s||s->customer_id<=0||s->generation<=0||s->up_bytes<0||s->down_bytes<0||s->up_bytes>MAX_COUNTER||s->down_bytes>MAX_COUNTER||!keys(s->sampled_at,k))return 0;
 sqlite3_stmt *st=NULL;int status=-1;int64_t up=0,down=0;
 Q("PRAGMA user_version");if(sqlite3_step(st)!=SQLITE_ROW||sqlite3_column_int(st,0)!=5)goto done;
 Q("SELECT generation,sampled_at,up_bytes,down_bytes FROM usage_checkpoints WHERE customer_id=?1");I(1,s->customer_id);int rc=sqlite3_step(st);
 if(rc==SQLITE_ROW){int64_t gen=sqlite3_column_int64(st,0),at=sqlite3_column_int64(st,1),u=sqlite3_column_int64(st,2),d=sqlite3_column_int64(st,3);
  if(s->generation<gen||s->sampled_at<at||(s->sampled_at==at&&(s->generation!=gen||s->up_bytes!=u||s->down_bytes!=d))){status=0;goto done;}
  if(s->generation==gen){if(s->up_bytes<u||s->down_bytes<d){status=0;goto done;}up=s->up_bytes-u;down=s->down_bytes-d;}
 }else if(rc!=SQLITE_DONE)goto done;
 if(up||down){const char *periods[]={"day","week","month","year"};
  for(int i=0;i<4;i++){
   Q("INSERT INTO usage_buckets(customer_id,period,bucket_start,down_bytes,up_bytes) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(customer_id,period,bucket_start) DO UPDATE SET down_bytes=down_bytes+excluded.down_bytes,up_bytes=up_bytes+excluded.up_bytes WHERE typeof(down_bytes)='integer' AND typeof(up_bytes)='integer' AND down_bytes<=9000000000000000-excluded.down_bytes AND up_bytes<=9000000000000000-excluded.up_bytes");
   I(1,s->customer_id);T(2,periods[i]);T(3,k[i]);I(4,down);I(5,up);STEP;if(sqlite3_changes(db)!=1)goto done;
  }
 }
 Q("INSERT INTO usage_checkpoints VALUES(?1,?2,?3,?4,?5) ON CONFLICT(customer_id) DO UPDATE SET generation=excluded.generation,sampled_at=excluded.sampled_at,up_bytes=excluded.up_bytes,down_bytes=excluded.down_bytes");I(1,s->customer_id);I(2,s->generation);I(3,s->sampled_at);I(4,s->up_bytes);I(5,s->down_bytes);STEP;status=1;
 done:sqlite3_finalize(st);return status;
}

int nf_usage_batch(sqlite3 *db,const nf_sample *s,size_t n){
 if(!db||!sqlite3_get_autocommit(db)||n>4096||(n&&!s))return 0;
 if(!n)return 1;
 for(size_t i=0;i<n;i++)for(size_t j=0;j<i;j++)if(s[i].customer_id==s[j].customer_id)return 0;
 if(!exec(db,"PRAGMA foreign_keys=ON")||!exec(db,"BEGIN IMMEDIATE"))return -1;
 int status=1;for(size_t i=0;i<n&&status==1;i++)status=checkpoint(db,&s[i]);
 if(status==1&&exec(db,"COMMIT"))return 1;
 exec(db,"ROLLBACK");return status==0?0:-1;
}
int nf_usage_checkpoint(sqlite3 *db,const nf_sample *s){return nf_usage_batch(db,s,1);}
