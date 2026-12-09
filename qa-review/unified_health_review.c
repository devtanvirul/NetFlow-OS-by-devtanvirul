/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "unified_health_review.h"
#include "native_readback_review.h"
#include "dhcp_identity.h"
#include "dhcp_dns_observe.h"
#include "web_listener_observe.h"
#include "nds_lifecycle_review.h"
#include "nds_config_review.h"
#include "nds_absence_review.h"
#include <time.h>
static int before(int64_t end){
 struct timespec t;
 return !clock_gettime(CLOCK_MONOTONIC,&t)&&(int64_t)t.tv_sec*1000+t.tv_nsec/1000000<end;
}
static int proof(nf_unified_health *c,nf_health_proof what,pid_t pid,int64_t end,uint64_t *generation){
 uint64_t g=0;
 if(!before(end)||c->proof(c->proof_ctx,what,pid,end,&g)!=1||!before(end))return 0;
 if(generation)*generation=g;
 return 1;
}
static int guard(nf_unified_health *c,int64_t end){
 nf_nft_guard_inventory i;
 return nf_native_offload_config(end)==1&&proof(c,NF_PROOF_CONTAINMENT,0,end,NULL)&&
  nf_native_guard_observe(&i,end)==1&&before(end);
}
static int firewall(nf_unified_health *c,int64_t end){
 return nf_native_fw4_postreload_observe(end)==1&&
        proof(c,NF_PROOF_FIREWALL,0,end,NULL)&&
        nf_native_fw4_postreload_observe(end)==1;
}
static int network(nf_unified_health *c,int64_t end){
 return proof(c,NF_PROOF_NETWORK,0,end,NULL)&&
  nf_native_network_profile(c->guest,end)==1&&
  nf_observe_bridge_membership(c->guest,c->members,c->member_count,end)==1;
}
static int dhcp(nf_unified_health *c,int64_t end){
 pid_t p=0,q=0;uint64_t a=0,b=0;
 return nf_native_dhcp_policy(c->guest,end)==1&&
  nf_native_service_pid(NF_SERVICE_DNSMASQ,&p,end)==NF_SERVICE_RUNNING&&
  nf_dnsmasq_generation(p,end,&a)==1&&a&&nf_dhcp_dns_exclusive_observe(p,c->guest,end)==1&&
  proof(c,NF_PROOF_DHCP,p,end,NULL)&&
  nf_native_service_pid(NF_SERVICE_DNSMASQ,&q,end)==NF_SERVICE_RUNNING&&p==q&&
  nf_dnsmasq_generation(q,end,&b)==1&&a==b&&nf_dhcp_dns_exclusive_observe(q,c->guest,end)==1&&
  nf_native_dhcp_policy(c->guest,end)==1;
}
static int nds_sample(void *opaque,int64_t end,nf_nds_lifecycle_sample *sample){
 nf_unified_health *c=opaque;
 nf_nft_guard_inventory inv;
 pid_t p=0,q=0;uint64_t first=0,last=0,native_first=0,native_last=0;
 if(!guard(c,end)||nf_native_guard_observe(&inv,end)!=1)return 0;
 sample->table=inv.nds_present?NF_NDS_PRESENT:NF_NDS_ABSENT;
 nf_service_inventory_state state=nf_native_service_pid(NF_SERVICE_OPENNDS,&p,end);
 if(state==NF_SERVICE_UNREGISTERED){
  if(nf_opennds_absence_observe(end)!=1||
     !proof(c,NF_PROOF_NDS_ABSENT,0,end,NULL)||
     nf_native_service_pid(NF_SERVICE_OPENNDS,&q,end)!=NF_SERVICE_UNREGISTERED||
     nf_opennds_absence_observe(end)!=1)return 0;
  sample->daemon=NF_NDS_ABSENT;
 }else if(state==NF_SERVICE_RUNNING){
  if(nf_opennds_generation(p,end,&native_first)!=1||!native_first||
     !proof(c,NF_PROOF_NDS_RUNNING,p,end,&first)||!first)return 0;
  sample->daemon=NF_NDS_PRESENT;
  sample->instance=first;sample->native_instance=native_first;
  sample->pinned_config=nf_nds_config_observe(end)==1&&
   proof(c,NF_PROOF_NDS_CONFIG,p,end,NULL)&&nf_nds_config_observe(end)==1;
  sample->control_ready=nf_native_nds_control_ready(end)==1;
  if(nf_native_service_pid(NF_SERVICE_OPENNDS,&q,end)!=NF_SERVICE_RUNNING||p!=q||
     !proof(c,NF_PROOF_NDS_RUNNING,q,end,&last)||first!=last||
     nf_opennds_generation(q,end,&native_last)!=1||native_first!=native_last)return 0;
 }else return 0;
 return guard(c,end);
}
static int nds(nf_unified_health *c,int starting,int64_t end){
 nf_nds_lifecycle_context ctx={nds_sample,c,NULL,NULL};
 return nf_nds_lifecycle_verify(&ctx,starting?NF_RELOAD_START_OPENNDS:NF_RELOAD_STOP_OPENNDS,end);
}
static int web(nf_unified_health *c,int ready,int64_t end){
 return nf_native_web_status(ready,end)==1&&
  proof(c,ready?NF_PROOF_WEB_START:NF_PROOF_WEB_STOP,0,end,NULL)&&
  nf_native_web_status(ready,end)==1;
}
int nf_unified_health_verify(void *opaque,nf_reload_step step,int64_t end){
 nf_unified_health *c=opaque;
 if(!c||!c->proof||c->uplink!=NF_WIRED_DHCP||(c->guest!=0&&c->guest!=1)||
    c->member_count>6||(c->member_count&&!c->members)||!before(end))return 0;
 if(!guard(c,end))return 0;
 int ok=0;
 switch(step){
  case NF_RELOAD_CHECK_GUARD:return 1;
  case NF_RELOAD_STOP_WEB:ok=web(c,0,end);break;
  case NF_RELOAD_STOP_OPENNDS:ok=nds(c,0,end);break;
  case NF_RELOAD_NETWORK:ok=network(c,end);break;
  case NF_RELOAD_FIREWALL:ok=firewall(c,end);break;
  case NF_RELOAD_DHCP:ok=dhcp(c,end);break;
  case NF_RELOAD_START_OPENNDS:ok=nds(c,1,end);break;
  case NF_RELOAD_START_WEB:ok=web(c,1,end);break;
  case NF_RELOAD_CHECK_HEALTH:
   ok=network(c,end)&&firewall(c,end)&&dhcp(c,end)&&
      nds(c,1,end)&&web(c,1,end)&&proof(c,NF_PROOF_END_TO_END,0,end,NULL);break;
  default:return 0;
 }
 return ok&&guard(c,end)&&before(end);
}
