#include "supervisor.h"
#include <limits.h>
int nf_supervise(nf_supervisor *s,int64_t now,nf_operation tick,nf_operation clear,void *ctx){
 if(!s||!tick||!clear||now<0||now>INT64_MAX-10000)return 0;
 if(!s->started||now<s->last_ms||now-s->last_ms>20000){s->healthy=0;if(!clear(ctx))return 0;s->started=1;s->next_ms=now;}
 s->last_ms=now;if(now<s->next_ms)return s->healthy;s->next_ms=now+5000;
 s->healthy=tick(ctx)==1;if(!s->healthy)clear(ctx);return s->healthy;
}
int nf_config_recover(nf_rollback *s,nf_journal persist,nf_operation restore,void *ctx){
 if(!s||!persist||!restore)return 0;
 if(!s->pending)return 1;
 nf_rollback clean={0,0};if(!restore(ctx)||!persist(&clean,ctx))return 0;
 *s=clean;return 1;
}
int nf_config_begin(nf_rollback *s,int64_t now,int64_t window,nf_operation snapshot,nf_journal persist,nf_operation apply,nf_operation restore,void *ctx){
 if(!s||s->pending||!snapshot||!persist||!apply||!restore||now<0||window<1000||window>300000||now>INT64_MAX-window)return 0;
 nf_rollback pending={1,now+window};if(!snapshot(ctx)||!persist(&pending,ctx))return 0;
 *s=pending;if(!apply(ctx)){nf_config_recover(s,persist,restore,ctx);return 0;}return 1;
}
int nf_config_confirm(nf_rollback *s,int64_t now,int verified,nf_journal persist,nf_operation restore,void *ctx){
 if(!s||!s->pending||!persist||!restore)return 0;
 if(now<0||now>=s->deadline_ms){nf_config_recover(s,persist,restore,ctx);return 0;}
 if(!verified)return 0;
 nf_rollback clean={0,0};if(!persist(&clean,ctx))return 0;*s=clean;return 1;
}
