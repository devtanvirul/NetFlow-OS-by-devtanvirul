#include "service_loop.h"
int nf_service_run(const nf_service_ops *o){
 if(!o||!o->tick||!o->clear||!o->clock_ms||!o->wait_ms||!o->stopping)return 0;
 nf_supervisor s={0};int ok=1;
 while(!o->stopping(o->ctx)){
  int64_t now=o->clock_ms(o->ctx);if(now<0){ok=0;break;}
  if(!nf_supervise(&s,now,o->tick,o->clear,o->ctx)){ok=0;break;}
  if(!o->wait_ms(1000,o->ctx)){ok=0;break;}
 }
 if(!o->clear(o->ctx))ok=0;
 return ok;
}
