#ifndef NF_ACCOUNTING_SETTINGS_H
#define NF_ACCOUNTING_SETTINGS_H
#include <sqlite3.h>
#include <stdint.h>
typedef struct {int collection,checkpoint;} nf_accounting_settings;
static inline int nf_accounting_valid(int64_t c,int64_t s){
 return (c==5||c==10||c==15||c==30||c==60)&&(s==30||s==60||s==120||s==300)&&s>=c;
}
/* Legacy v5 databases remain readable; explicit offline extension required for writes. */
static inline int nf_accounting_read(sqlite3 *db,nf_accounting_settings *v){
 sqlite3_stmt *q=NULL;int ok=0;
 if(sqlite3_prepare_v2(db,"SELECT 1 FROM sqlite_master WHERE type='table' AND name='accounting_settings'",-1,&q,NULL)!=SQLITE_OK)goto done;
 int rc=sqlite3_step(q);sqlite3_finalize(q);q=NULL;
 if(rc==SQLITE_DONE){*v=(nf_accounting_settings){15,60};return 1;}
 if(rc!=SQLITE_ROW||sqlite3_prepare_v2(db,"SELECT collection_seconds,checkpoint_seconds FROM accounting_settings WHERE singleton=1",-1,&q,NULL)!=SQLITE_OK)goto done;
 if(sqlite3_step(q)==SQLITE_ROW&&sqlite3_column_type(q,0)==SQLITE_INTEGER&&sqlite3_column_type(q,1)==SQLITE_INTEGER&&nf_accounting_valid(sqlite3_column_int64(q,0),sqlite3_column_int64(q,1))){
  *v=(nf_accounting_settings){sqlite3_column_int(q,0),sqlite3_column_int(q,1)};ok=1;
 }
 done:sqlite3_finalize(q);return ok;
}
static inline int nf_accounting_due(int64_t now,int64_t last,int seconds){
 return now>=0&&last>=0&&now>=last&&now-last>=(int64_t)seconds*1000;
}
#endif
