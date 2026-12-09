/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "nds_lifecycle_review.h"
#include <time.h>
#include <errno.h>
static int64_t now_ms(void){
 struct timespec t;
 if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
 return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int pause_until(int64_t when,int64_t end){
 if(when>=end)return 0;
 struct timespec t={when/1000,(when%1000)*1000000};
 int rc;
 do{rc=clock_nanosleep(CLOCK_MONOTONIC,TIMER_ABSTIME,&t,NULL);}while(rc==EINTR);
 int64_t now=now_ms();
 return !rc&&now>=when&&now<end;
}
static int valid(const nf_nds_lifecycle_sample *s,int starting){
 if(starting)return s->daemon==NF_NDS_PRESENT&&s->table==NF_NDS_PRESENT&&
   s->pinned_config==1&&s->control_ready==1&&s->instance!=0&&s->native_instance!=0;
 return s->daemon==NF_NDS_ABSENT&&s->table==NF_NDS_ABSENT&&
   s->instance==0&&s->native_instance==0&&s->control_ready==0;
}
int nf_nds_lifecycle_verify(void *opaque,nf_reload_step step,int64_t end_ms){
 nf_nds_lifecycle_context *c=opaque;
 int64_t now=now_ms();
 if(!c||now<0||now>=end_ms)return 0;
 if(step!=NF_RELOAD_START_OPENNDS&&step!=NF_RELOAD_STOP_OPENNDS){
  if(!c->other||c->other(c->other_ctx,step,end_ms)!=1)return 0;
  now=now_ms();return now>=0&&now<end_ms;
 }
 if(!c->sample)return 0;
 unsigned consecutive=0;
 uint64_t instance=0,native_instance=0;
 for(unsigned attempts=0;attempts<100;attempts++){
  nf_nds_lifecycle_sample s={0};
  if(c->sample(c->sample_ctx,end_ms,&s)!=1)return 0;
  now=now_ms();if(now<0||now>=end_ms)return 0;
  /* An incomplete or untrusted inventory is a hard failure, not stopped. */
  if((s.daemon!=NF_NDS_ABSENT&&s.daemon!=NF_NDS_PRESENT)||
     (s.table!=NF_NDS_ABSENT&&s.table!=NF_NDS_PRESENT))return 0;
  if(!valid(&s,step==NF_RELOAD_START_OPENNDS))consecutive=0;
  else{
   if(consecutive&&(instance!=s.instance||native_instance!=s.native_instance))consecutive=0;
   instance=s.instance;native_instance=s.native_instance;
   if(++consecutive==3)return 1;
  }
  if(!pause_until(now+100,end_ms))return 0;
 }
 return 0;
}
