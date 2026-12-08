#include "usage_buffer.h"
#include <string.h>
static int64_t day(int64_t t){return (t+21600)/86400;}
int nf_buffer_flush(nf_usage_buffer *b,sqlite3 *db){
 if(!b||!db)return 0;
 if(!b->dirty)return 1;
 if(nf_usage_batch(db,b->latest,b->count)!=1)return 0;
 b->dirty=0;return 1;
}
int nf_buffer_sample(nf_usage_buffer *b,sqlite3 *db,const nf_sample *s,size_t n,int64_t ms,int64_t interval){
 if(!b||!db||n!=b->count||n>4096||(n&&(!s||!b->latest))||ms<0||interval<1000||interval>300000)return 0;
 if(!n)return 1;
 for(size_t i=0;i<n;i++){
  if(s[i].customer_id<=0||s[i].generation<=0||s[i].sampled_at<1577836800||s[i].sampled_at>253402214399LL||s[i].sampled_at!=s[0].sampled_at||s[i].up_bytes<0||s[i].down_bytes<0||s[i].up_bytes>9000000000000000LL||s[i].down_bytes>9000000000000000LL)return 0;
  if(b->initialized){const nf_sample *p=&b->latest[i];if(s[i].customer_id!=p->customer_id||s[i].generation!=p->generation||s[i].sampled_at<p->sampled_at||s[i].up_bytes<p->up_bytes||s[i].down_bytes<p->down_bytes||(s[i].sampled_at==p->sampled_at&&(s[i].up_bytes!=p->up_bytes||s[i].down_bytes!=p->down_bytes)))return 0;}
 }
 if(b->initialized&&ms<b->last_flush_ms)return 0;
 /* Flush the last old-day sample before replacing it; interval crossing midnight
    still uses the next sample's day, as in v0.8. */
 if(b->initialized&&day(s[0].sampled_at)!=day(b->latest[0].sampled_at)){if(!nf_buffer_flush(b,db))return 0;b->last_flush_ms=ms;}
 int changed=!b->initialized;if(b->initialized)for(size_t i=0;i<n;i++)if(s[i].up_bytes!=b->latest[i].up_bytes||s[i].down_bytes!=b->latest[i].down_bytes)changed=1;
 memcpy(b->latest,s,n*sizeof *s);if(changed)b->dirty=1;
 if(!b->initialized||ms-b->last_flush_ms>=interval){if(!nf_buffer_flush(b,db))return 0;b->last_flush_ms=ms;}
 b->initialized=1;return 1;
}
