/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "unified_health_review.h"
#include "native_readback_review.h"
#include "dhcp_identity.h"
#include "dhcp_dns_observe.h"
#include "web_listener_observe.h"
#include <assert.h>
#include <stdio.h>
#include <time.h>
static unsigned denied,seen,failed_native,fw_reads,fw_fail_at;
static int started=1;
static unsigned nds_calls,change_pid;
static int64_t ms(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;}
static int allow(unsigned n,int64_t end){return ms()<end&&failed_native!=n;}
int nf_native_guard_observe(nf_nft_guard_inventory *out,int64_t end){out->nds_present=started;return allow(1,end);}
nf_service_inventory_state nf_native_service_pid(nf_service_name service,pid_t *p,int64_t end){
 *p=0;if(!allow(2,end))return NF_SERVICE_UNKNOWN;
 if(service==NF_SERVICE_OPENNDS&&!started)return NF_SERVICE_UNREGISTERED;
 *p=service==NF_SERVICE_DNSMASQ?42:(change_pid&&++nds_calls%2==0?44:43);return NF_SERVICE_RUNNING;
}
int nf_native_fw4_postreload_observe(int64_t end){return ++fw_reads!=fw_fail_at&&allow(9,end);}
int nf_opennds_absence_observe(int64_t end){return !started&&allow(12,end);}
int nf_nds_config_observe(int64_t end){return allow(11,end);}
int nf_native_nds_control_ready(int64_t end){return allow(3,end)&&started;}
int nf_dnsmasq_generation(pid_t p,int64_t end,uint64_t *g){*g=42;return p==42&&allow(4,end);}
int nf_opennds_generation(pid_t p,int64_t end,uint64_t *g){*g=(uint64_t)p;return p==43&&allow(10,end);}
int nf_dhcp_dns_exclusive_observe(pid_t p,int g,int64_t end){(void)g;return p==42&&allow(5,end);}
int nf_native_network_profile(int g,int64_t end){(void)g;return allow(6,end);}
int nf_native_dhcp_policy(int g,int64_t end){(void)g;return allow(14,end);}
int nf_native_offload_config(int64_t end){return allow(13,end);}
int nf_observe_bridge_membership(int g,const nf_bridge_member *m,unsigned n,int64_t end){(void)g;(void)m;(void)n;return allow(7,end);}
int nf_native_web_status(int ready,int64_t end){(void)ready;return allow(8,end);}
static int proof(void *ctx,nf_health_proof what,pid_t p,int64_t end,uint64_t *g){
 (void)ctx;assert(ms()<end);
 seen|=1u<<(unsigned)what;
 if(what==NF_PROOF_DHCP)assert(p==42);
 if(what==NF_PROOF_NDS_RUNNING||what==NF_PROOF_NDS_CONFIG){assert(p==43||p==44);*g=123;}
 return denied!=(unsigned)what;
}
int main(void){
 nf_unified_health c={.uplink=NF_WIRED_DHCP,.guest=0,.proof=proof};
 assert(nf_unified_health_verify(&c,NF_RELOAD_CHECK_HEALTH,ms()+2000));
 const nf_health_proof required[]={NF_PROOF_CONTAINMENT,NF_PROOF_NETWORK,NF_PROOF_FIREWALL,NF_PROOF_DHCP,NF_PROOF_NDS_RUNNING,NF_PROOF_NDS_CONFIG,NF_PROOF_WEB_START,NF_PROOF_END_TO_END};
 for(unsigned i=0;i<sizeof required/sizeof *required;i++){
  assert(seen&(1u<<required[i]));denied=required[i];
  assert(!nf_unified_health_verify(&c,NF_RELOAD_CHECK_HEALTH,ms()+450));
 }
 denied=0;
 for(failed_native=1;failed_native<=11;failed_native++)
  assert(!nf_unified_health_verify(&c,NF_RELOAD_CHECK_HEALTH,ms()+450));
 failed_native=13;assert(!nf_unified_health_verify(&c,NF_RELOAD_CHECK_GUARD,ms()+450));
 failed_native=14;assert(!nf_unified_health_verify(&c,NF_RELOAD_DHCP,ms()+450));
 failed_native=0;
 fw_reads=0;fw_fail_at=2;
 assert(!nf_unified_health_verify(&c,NF_RELOAD_FIREWALL,ms()+1000)&&fw_reads==2);
 fw_reads=0;fw_fail_at=2;
 assert(!nf_unified_health_verify(&c,NF_RELOAD_CHECK_HEALTH,ms()+1000)&&fw_reads==2);
 fw_fail_at=0;
 change_pid=1;assert(!nf_unified_health_verify(&c,NF_RELOAD_START_OPENNDS,ms()+1000));change_pid=0;
 started=0;assert(nf_unified_health_verify(&c,NF_RELOAD_STOP_OPENNDS,ms()+1000));
 failed_native=12;assert(!nf_unified_health_verify(&c,NF_RELOAD_STOP_OPENNDS,ms()+1000));failed_native=0;
 denied=NF_PROOF_NDS_ABSENT;assert(!nf_unified_health_verify(&c,NF_RELOAD_STOP_OPENNDS,ms()+1000));
 denied=NF_PROOF_WEB_STOP;assert(!nf_unified_health_verify(&c,NF_RELOAD_STOP_WEB,ms()+1000));
 denied=0;failed_native=8;assert(!nf_unified_health_verify(&c,NF_RELOAD_STOP_WEB,ms()+1000));failed_native=0;
 denied=0;c.uplink=NF_WIRED_PPPOE;assert(!nf_unified_health_verify(&c,NF_RELOAD_CHECK_GUARD,ms()+1000));
 c.uplink=NF_WISP_DHCP;assert(!nf_unified_health_verify(&c,NF_RELOAD_CHECK_GUARD,ms()+1000));
 c.uplink=NF_WIRED_DHCP;assert(!nf_unified_health_verify(&c,NF_RELOAD_CHECK_GUARD,0));
 c.proof=NULL;assert(!nf_unified_health_verify(&c,NF_RELOAD_CHECK_GUARD,ms()+1000));
 puts("PASS: unified health rejects every missing supplemental proof and failed native check; unqualified modes and ambiguous daemon state fail closed");
 return 0;
}
