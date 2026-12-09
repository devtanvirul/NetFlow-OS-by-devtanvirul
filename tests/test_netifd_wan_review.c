/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "netifd_wan_review.h"
#include "native_readback_review.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#define BASE "\"up\":true,\"pending\":false,\"available\":true,\"dynamic\":false,\"proto\":\"dhcp\",\"device\":\"wan\",\"l3_device\":\"wan\","
#define ADDR "\"ipv4-address\":[{\"address\":\"198.51.100.20\",\"mask\":24}],"
#define ROUTE "\"route\":[{\"target\":\"0.0.0.0\",\"mask\":0,\"nexthop\":\"198.51.100.1\",\"source\":\"198.51.100.20/32\"}],"
#define DATA "\"data\":{\"dhcpserver\":\"198.51.100.1\",\"leasetime\":3600}"
static const char valid[]="{" BASE ADDR ROUTE DATA "}";
static int64_t ms(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;}
static int calls;
int nf_observe_wired_dhcp_match(int g,const char *l,unsigned p,const char *gw,int64_t end){
 calls++;return g==0&&!strcmp(l,"198.51.100.20")&&p==24&&!strcmp(gw,"198.51.100.1")&&ms()<end;
}
static void reject(const char *json){
 nf_netifd_wan w;
 assert(!nf_netifd_wan_parse(json,strlen(json),0,&w)&&!w.local[0]&&!w.lease);
}
int main(int argc,char **argv){
 if(argc>1){
  assert(argc==4&&!strcmp(argv[0],"/bin/ubus")&&!strcmp(argv[1],"call")&&
    !strcmp(argv[2],"network.interface.wan")&&!strcmp(argv[3],"status"));
  puts(valid);return 0;
 }
 nf_netifd_wan w;
 assert(nf_netifd_wan_parse(valid,strlen(valid),0,&w)&&w.prefix==24&&w.lease==3600);
 reject("{" BASE ADDR ROUTE "\"data\":{}}");
 reject("{" BASE ADDR ROUTE DATA ",\"up\":true}");
 reject("{" BASE ADDR "\"route\":[]," DATA "}");
 reject("{" BASE "\"ipv4-address\":[{\"address\":\"192.168.1.20\",\"mask\":24}]," ROUTE DATA "}");
 reject("{" BASE ADDR ROUTE DATA ",\"ip4table\":100}");
 assert(nf_native_wired_status(0,ms()+1500)&&calls==1);
 assert(!nf_native_wired_status(1,ms()+1500));
 assert(!nf_native_wired_status(0,0));
 puts("PASS: pinned-schema WAN status, lease metadata, overlap/duplicate/policy rejection and fixed ubus-to-kernel comparison contract");
 return 0;
}
