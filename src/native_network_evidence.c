/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Root-only diagnostic; not a native health/activation provider.
 * Fixed wired IPv4 profile, no request-supplied path/device, no writes. */
#define _GNU_SOURCE
#include "native_readback_review.h"
#include "pending_evidence.h"
#include "snapshot_profile.h"
#include "runtime_uplink.h"
#include <stdlib.h>
#include <fcntl.h>
#include <sys/file.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static int64_t clock_ms(void){
 struct timespec t;
 if(clock_gettime(CLOCK_MONOTONIC,&t)||t.tv_sec<0||t.tv_sec>INT64_MAX/1000-21)return -1;
 return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
/* Read committed config directly as well as effective UCI output.
 * A delta that masks unsafe committed defaults is not release evidence.
 * Same strict reader used by managed runtime, no raw config output. */
static int committed_offload(int64_t end){
 int64_t start=clock_ms();if(start<0||start>=end)return 0;
 int dir=open("/etc/config",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 char *buf=malloc(65537);
 int ok=dir>=0&&buf&&nf_runtime_offload_read(dir,buf);
 if(dir>=0)close(dir);
 free(buf);
 int64_t last=clock_ms();return ok&&last>=start&&last<end;
}
static int observe_fw4(void *ctx){
 int64_t end=*(int64_t *)ctx;
 return committed_offload(end)&&nf_native_fw4_policy_observe(end)&&nf_native_offload_config(end)&&
        nf_native_fw4_policy_observe(end)&&committed_offload(end)&&clock_ms()>=0&&clock_ms()<end;
}
/* Fixed root-only path; nonblocking lock, no writes or guard changes. */
static int pending_probe(int next){
 int state=open("/etc/netflow",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 int j=state<0?-1:openat(state,"uci-journal",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 int active=open("/etc/config",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 int64_t start=clock_ms(),end=start+8000;
 int ok=j>=0&&active>=0&&start>=0&&!flock(j,LOCK_EX|LOCK_NB)&&
        nf_pending_evidence(j,active,next,observe_fw4,&end);
 if(active>=0)close(active);
 if(j>=0)close(j);
 if(state>=0)close(state);
 printf("{\"pending_firewall_evidence_observed\":%s,\"activation_ready\":false}\n",ok?"true":"false");
 return ok?0:1;
}
typedef struct {int profile,network,dns,nds,firewall;int64_t end;} native_sample;
static int sample_native(void *opaque,const char *data,size_t len,const char *wireless,size_t wlen){
 native_sample *s=opaque;nf_snapshot_profile p;nf_wireless_intent intent;
 s->profile=nf_snapshot_profile_parse(data,len,&p)&&nf_wireless_intent_parse(wireless,wlen,p.mode,p.guest,&intent);
 if(!s->profile)return 1; /* valid binding, unsupported profile */
 /* No guessed station name; use repeated native wireless/bridge samples. */
 s->network=nf_native_topology_sample(p.mode,p.guest,&intent,s->end)==1;
 s->dns=nf_native_dns_sample(p.mode,p.guest,s->end)==1;
 s->nds=nf_native_nds_sample(s->end)==1;
 s->firewall=observe_fw4(&s->end)==1;
 return clock_ms()>=0&&clock_ms()<s->end;
}
static int native_probe(int next){
 int state=open("/etc/netflow",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 int j=state<0?-1:openat(state,"uci-journal",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 int active=open("/etc/config",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 int64_t now=clock_ms();native_sample s={.end=now+20000};
 int bound=j>=0&&active>=0&&now>=0&&!flock(j,LOCK_EX|LOCK_NB)&&
  nf_live_owned_pending_visit_pair(j,active,next,sample_native,&s);
 int64_t last=clock_ms();
 bound=bound&&last>=0&&last<s.end;
 if(active>=0)close(active);
 if(j>=0)close(j);
 if(state>=0)close(state);
 if(!bound)s=(native_sample){0};
 printf("{\"snapshot_bound\":%s,\"profile_observed\":%s,\"network_observed\":%s,\"dns_sampled\":%s,\"nds_sampled\":%s,\"firewall_observed\":%s,\"activation_ready\":false}\n",
  bound?"true":"false",s.profile?"true":"false",s.network?"true":"false",
  s.dns?"true":"false",s.nds?"true":"false",s.firewall?"true":"false");
 return bound&&s.profile&&s.network&&s.dns&&s.nds&&s.firewall?0:1;
}
/* Internal read-only watchdog probe: parent already owns journal lock.
 * Does not try to reacquire it, write anything or authorize activation. */
static int recovery_probe(int health){
 int64_t now=clock_ms();
 if(now<0)return 1;
 int64_t end=now+8000;
 if(!nf_native_tx_guard_observe(health,end))return 1;
 if(health&&(!committed_offload(end)||!nf_native_offload_config(end)||
             !nf_native_tx_guard_observe(1,end)||!committed_offload(end)))return 1;
 int64_t last=clock_ms();
 return last>=0&&last<end?0:1;
}
int main(int argc,char **argv){
 if(geteuid()!=0||argc!=2)return 2;
 if(!strcmp(argv[1],"--recovery-guard"))return recovery_probe(0);
 if(!strcmp(argv[1],"--recovery-health"))return recovery_probe(1);
 if(!strcmp(argv[1],"--pending-native-prior"))return native_probe(0);
 if(!strcmp(argv[1],"--pending-native-next"))return native_probe(1);
 if(!strcmp(argv[1],"--pending-prior"))return pending_probe(0);
 if(!strcmp(argv[1],"--pending-next"))return pending_probe(1);
 int guest;
 if(!strcmp(argv[1],"--wired-guest-off"))guest=0;
 else if(!strcmp(argv[1],"--wired-guest-on"))guest=1;
 else return 2;
 struct timespec t;
 if(clock_gettime(CLOCK_MONOTONIC,&t)||t.tv_sec<0||t.tv_sec>INT64_MAX/1000-10)return 2;
 int64_t end=(int64_t)t.tv_sec*1000+t.tv_nsec/1000000+8000;
 int network=nf_native_network_profile(guest,end)==1;
 int dhcp=nf_native_dhcp_policy(guest,end)==1;
 int offload=committed_offload(end)&&nf_native_offload_config(end)&&committed_offload(end);
 /* Only aggregate booleans; no config, network identity or credentials.
  * Even all three observed checks do NOT qualify native activation. */
 printf("{\"network_observed\":%s,\"dhcp_policy_observed\":%s,\"offload_policy_observed\":%s,\"activation_ready\":false}\n",
        network?"true":"false",dhcp?"true":"false",offload?"true":"false");
 return network&&dhcp&&offload?0:1;
}
