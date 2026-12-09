/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Root-only diagnostic; not a native health/activation provider.
 * Fixed wired IPv4 profile, no request-supplied path/device, no writes. */
#define _GNU_SOURCE
#include "native_readback_review.h"
#include "pending_evidence.h"
#include <fcntl.h>
#include <sys/file.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static int64_t clock_ms(void){
 struct timespec t;
 if(clock_gettime(CLOCK_MONOTONIC,&t)||t.tv_sec<0||t.tv_sec>INT64_MAX/1000-10)return -1;
 return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int observe_fw4(void *ctx){
 int64_t end=*(int64_t *)ctx;
 return nf_native_fw4_policy_observe(end)&&nf_native_offload_config(end)&&
        nf_native_fw4_policy_observe(end)&&clock_ms()>=0&&clock_ms()<end;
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
int main(int argc,char **argv){
 if(geteuid()!=0||argc!=2)return 2;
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
 int offload=nf_native_offload_config(end)==1;
 /* Only aggregate booleans; no config, network identity or credentials.
  * Even all three observed checks do NOT qualify native activation. */
 printf("{\"network_observed\":%s,\"dhcp_policy_observed\":%s,\"offload_policy_observed\":%s,\"activation_ready\":false}\n",
        network?"true":"false",dhcp?"true":"false",offload?"true":"false");
 return network&&dhcp&&offload?0:1;
}
