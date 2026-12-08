#include "service_loop.h"
#include <assert.h>
#include <stdio.h>
typedef struct {int64_t ms;int ticks,clears,fail,stop,clockfail;} f;
static int tick(void *p){f *x=p;x->ticks++;return !x->fail;}
static int clear(void *p){((f*)p)->clears++;return 1;}
static int64_t clockms(void *p){f *x=p;return x->clockfail?-1:x->ms;}
static int waitms(unsigned n,void *p){f *x=p;x->ms+=n;if(x->ms>=11000)x->stop=1;return 1;}
static int stop(void *p){return ((f*)p)->stop;}
int main(void){f x={0};nf_service_ops o={tick,clear,clockms,waitms,stop,&x};assert(nf_service_run(&o)&&x.ticks==3&&x.clears==2);x=(f){.fail=1};assert(!nf_service_run(&o)&&x.ticks==1&&x.clears==3);x=(f){.clockfail=1};assert(!nf_service_run(&o)&&x.ticks==0&&x.clears==1);puts("foreground loop tests passed");return 0;}
