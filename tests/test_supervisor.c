#include "supervisor.h"
#include <assert.h>
#include <stdio.h>
typedef struct {int tick,clear,fail,live,saved,restore_fail,persist_fail;nf_rollback journal;} fixture;
static int tick(void *p){fixture *f=p;f->tick++;return !f->fail;}
static int clear(void *p){fixture *f=p;f->clear++;return 1;}
static int snapshot(void *p){fixture *f=p;f->saved=f->live;return 1;}
static int persist(const nf_rollback *s,void *p){fixture *f=p;if(f->persist_fail)return 0;f->journal=*s;return 1;}
static int apply(void *p){fixture *f=p;assert(f->journal.pending);f->live=2;return !f->fail;}
static int restore(void *p){fixture *f=p;if(f->restore_fail)return 0;f->live=f->saved;return 1;}
int main(void){fixture f={0};nf_supervisor s={0};assert(nf_supervise(&s,100,tick,clear,&f)&&f.tick==1&&f.clear==1);assert(nf_supervise(&s,1000,tick,clear,&f)&&f.tick==1);f.fail=1;assert(!nf_supervise(&s,5100,tick,clear,&f)&&f.clear==2);f.fail=0;assert(nf_supervise(&s,30000,tick,clear,&f)&&f.clear==3);assert(nf_supervise(&s,1,tick,clear,&f)&&f.clear==4);
 nf_rollback r={0};f.live=1;assert(nf_config_begin(&r,0,5000,snapshot,persist,apply,restore,&f)&&r.pending&&f.live==2);assert(!nf_config_confirm(&r,10,0,persist,restore,&f)&&r.pending);assert(!nf_config_confirm(&r,5000,1,persist,restore,&f)&&!r.pending&&f.live==1);assert(nf_config_begin(&r,0,5000,snapshot,persist,apply,restore,&f));r=f.journal;assert(nf_config_recover(&r,persist,restore,&f)&&f.live==1&&!r.pending);assert(nf_config_begin(&r,0,5000,snapshot,persist,apply,restore,&f));assert(nf_config_confirm(&r,100,1,persist,restore,&f)&&f.live==2&&!r.pending);f.live=1;f.fail=1;assert(!nf_config_begin(&r,0,5000,snapshot,persist,apply,restore,&f)&&f.live==1&&!r.pending);f.restore_fail=1;assert(!nf_config_begin(&r,0,5000,snapshot,persist,apply,restore,&f)&&r.pending);f.restore_fail=0;assert(nf_config_recover(&r,persist,restore,&f)&&!r.pending&&f.live==1);f.persist_fail=1;assert(!nf_config_begin(&r,0,5000,snapshot,persist,apply,restore,&f)&&f.live==1&&!r.pending);puts("supervisor and rollback state tests passed");return 0;}
