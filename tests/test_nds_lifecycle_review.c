/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "nds_lifecycle_review.h"
#include <assert.h>
#include <stdio.h>
#include <time.h>
typedef struct {const nf_nds_lifecycle_sample *rows;unsigned n,used;int fail,other;} fixture;
static int64_t ms(void){
 struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));
 return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int sample(void *ctx,int64_t end,nf_nds_lifecycle_sample *s){
 fixture *f=ctx;assert(ms()<end);
 if(f->fail||f->used>=f->n)return 0;
 *s=f->rows[f->used++];return 1;
}
static int other(void *ctx,nf_reload_step step,int64_t end){
 fixture *f=ctx;assert(ms()<end&&step==NF_RELOAD_CHECK_GUARD);f->other++;return 1;
}
#define READY(id) {NF_NDS_PRESENT,NF_NDS_PRESENT,1,1,id,id}
#define NATIVE(id) {NF_NDS_PRESENT,NF_NDS_PRESENT,1,1,1,id}
#define STOPPED {NF_NDS_ABSENT,NF_NDS_ABSENT,0,0,0,0}
int main(void){
 const nf_nds_lifecycle_sample start[]={READY(1),READY(2),READY(2),READY(2)};
 const nf_nds_lifecycle_sample stop[]={
  {NF_NDS_ABSENT,NF_NDS_PRESENT,0,0,0,0},STOPPED,STOPPED,STOPPED};
 const nf_nds_lifecycle_sample unknown[]={{NF_NDS_UNKNOWN,NF_NDS_ABSENT,0,0,0,0}};
 const nf_nds_lifecycle_sample not_ready[]={
  {NF_NDS_PRESENT,NF_NDS_PRESENT,0,1,1,1},READY(1),
  {NF_NDS_PRESENT,NF_NDS_PRESENT,1,0,1,1},READY(1),READY(1),READY(1)};
 fixture f={start,4,0,0,0};
 nf_nds_lifecycle_context c={sample,&f,other,&f};
 int64_t begin=ms();
 assert(nf_nds_lifecycle_verify(&c,NF_RELOAD_START_OPENNDS,begin+2000)&&f.used==4&&ms()-begin>=300);
 const nf_nds_lifecycle_sample native[]={NATIVE(1),NATIVE(2),NATIVE(2),NATIVE(2)};
 f=(fixture){native,4,0,0,0};
 assert(nf_nds_lifecycle_verify(&c,NF_RELOAD_START_OPENNDS,ms()+2000)&&f.used==4);
 f=(fixture){stop,4,0,0,0};
 assert(nf_nds_lifecycle_verify(&c,NF_RELOAD_STOP_OPENNDS,ms()+2000)&&f.used==4);
 f=(fixture){unknown,1,0,0,0};
 assert(!nf_nds_lifecycle_verify(&c,NF_RELOAD_STOP_OPENNDS,ms()+2000)&&f.used==1);
 f=(fixture){not_ready,6,0,0,0};
 assert(nf_nds_lifecycle_verify(&c,NF_RELOAD_START_OPENNDS,ms()+2000)&&f.used==6);
 f=(fixture){start,4,0,0,0};
 assert(!nf_nds_lifecycle_verify(&c,NF_RELOAD_START_OPENNDS,ms()+50)&&f.used==1);
 f.fail=1;assert(!nf_nds_lifecycle_verify(&c,NF_RELOAD_STOP_OPENNDS,ms()+2000));
 assert(nf_nds_lifecycle_verify(&c,NF_RELOAD_CHECK_GUARD,ms()+2000)&&f.other==1);
 c.other=NULL;assert(!nf_nds_lifecycle_verify(&c,NF_RELOAD_CHECK_HEALTH,ms()+2000));
 puts("PASS: stable openNDS instance, explicit stopped evidence, config/control readiness, unknown and deadline rejection");
 return 0;
}
