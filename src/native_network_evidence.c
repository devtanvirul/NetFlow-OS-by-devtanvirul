/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Root-only diagnostic; not a native health/activation provider.
 * Fixed wired IPv4 profile, no request-supplied path/device, no writes. */
#define _POSIX_C_SOURCE 200809L
#include "native_readback_review.h"
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
int main(int argc,char **argv){
 if(geteuid()!=0||argc!=2)return 2;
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
