/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#ifndef NF_NATIVE_COORDINATOR_REVIEW
#error "Review-only coordinator; never install or activate"
#endif
#include "native_coordinator_review.h"
#include "topology_recovery.h"
#include <time.h>
static int64_t ms(void){
 struct timespec t;
 if(clock_gettime(CLOCK_MONOTONIC,&t)||t.tv_sec<0||t.tv_sec>INT64_MAX/1000-1)return -1;
 return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int before(int64_t end){int64_t n=ms();return n>=0&&n<end;}
static int profile(const nf_unified_health *p){
 return p&&p->proof&&p->uplink==NF_WIRED_DHCP&&(p->guest==0||p->guest==1)&&
        p->member_count<=6&&(!p->member_count||p->members);
}
static int base(const nf_native_coordinator *c){
 return c&&profile(c->prior)&&c->step_ms&&c->step_ms<=10000&&
        c->recovery_ms&&c->recovery_ms<=90000;
}
static int authorized(const nf_native_coordinator *c){
 return base(c)&&profile(c->next)&&c->prior!=c->next&&c->decision&&c->management;
}
typedef struct {
 nf_native_coordinator *c;
 nf_unified_health *health;
 int64_t end;
} phase;
static int service(void *opaque,nf_reload_step step){
 phase *p=opaque;
 nf_topology_service_context svc={nf_unified_health_verify,p->health,p->c->step_ms};
 return before(p->end)&&nf_topology_service_step_until(&svc,step,p->end)==1&&before(p->end);
}
int nf_native_recover_review(nf_native_coordinator *c){
 if(!base(c))return 0;
 int64_t start=ms();
 if(start<0||start>INT64_MAX-c->recovery_ms)return 0;
 phase p={c,c->prior,start+c->recovery_ms};
 /* Prior context only, even if next profile or session is unavailable.
  * Existing pending scope/byte comparison retains journal on failure. */
 return nf_topology_recover_pending(c->journal,c->active,service,&p);
}
typedef struct {
 phase p;
 int64_t deadline_s;
 unsigned scope;
} apply;
static int current(apply *a,int64_t deadline){
 return deadline==a->deadline_s&&before(a->p.end)&&
  a->p.c->decision(a->p.c->decision_ctx,deadline)==1&&before(a->p.end);
}
static int apply_step(void *opaque,nf_reload_step step){
 apply *a=opaque;
 return current(a,a->deadline_s)&&service(&a->p,step)&&current(a,a->deadline_s);
}
static int publication(void *opaque,int64_t deadline){
 apply *a=opaque;
 return current(a,deadline)&&apply_step(a,NF_RELOAD_CHECK_GUARD);
}
static int reload(void *opaque){
 apply *a=opaque;nf_native_coordinator *c=a->p.c;unsigned scope;
 return nf_live_pending_scope(c->journal,&scope)&&scope==a->scope&&
  nf_live_next_matches(c->journal,c->active)&&nf_topology_reload(scope,apply_step,a)&&
  nf_live_next_matches(c->journal,c->active)&&before(a->p.end);
}
static int recover(void *opaque){
 apply *a=opaque;return nf_native_recover_review(a->p.c);
}
static int init(apply *a,nf_native_coordinator *c,int64_t deadline){
 if(!authorized(c)||deadline<=0||deadline>INT64_MAX/1000)return 0;
 *a=(apply){{c,c->next,deadline*1000},deadline,0};
 return 1;
}
int nf_native_begin_review(nf_native_coordinator *c,int candidate,int64_t deadline,const char *id,const char *owner){
 apply a;
 if(!init(&a,c,deadline)||!before(a.p.end)||
    !nf_live_change_scope(c->active,candidate,&a.scope)||!a.scope)return 0;
 return nf_live_begin_owned_guarded_recovery(c->journal,c->active,candidate,deadline,id,owner,
   reload,&a,publication,&a,recover,&a);
}
static int confirm_health(void *opaque){
 apply *a=opaque;nf_native_coordinator *c=a->p.c;
 return apply_step(a,NF_RELOAD_CHECK_GUARD)&&apply_step(a,NF_RELOAD_CHECK_HEALTH)&&
  current(a,a->deadline_s)&&c->management(c->management_ctx,a->p.end)==1&&
  current(a,a->deadline_s)&&apply_step(a,NF_RELOAD_CHECK_GUARD);
}
int nf_native_confirm_review(nf_native_coordinator *c,int64_t deadline,const char *id,const char *owner){
 apply a;
 if(!init(&a,c,deadline))return 0;
 int64_t now=ms();if(now<0)return 0;
 /* Journal authenticates marker owner/ID before invoking recovery.
  * Its stored deadline is independently checked against caller deadline
  * by publication() before any positive confirmation. */
 return nf_live_confirm_owned_review(c->journal,c->active,now/1000,id,owner,
   publication,&a,confirm_health,&a,recover,&a);
}
