/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "netifd_wan_review.h"
#include "network_policy_review.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define BASE "\"up\":true,\"pending\":false,\"available\":true,\"dynamic\":false,\"ipv6-address\":[],\"ipv6-prefix\":[],\"ipv6-prefix-assignment\":[],\"inactive\":{\"ipv4-address\":[],\"ipv6-address\":[],\"route\":[]},"
#define STATIC(n,d,a,m) "{" BASE "\"interface\":\"" n "\",\"proto\":\"static\",\"device\":\"" d "\",\"l3_device\":\"" d "\",\"ipv4-address\":[{\"address\":\"" a "\",\"mask\":" m "}],\"route\":[]}"
#define PPP(dev,peer) "{" BASE "\"interface\":\"wan\",\"proto\":\"pppoe\",\"device\":\"wan\",\"l3_device\":\"" dev "\",\"ipv4-address\":[{\"address\":\"198.51.100.20\",\"mask\":32,\"ptpaddress\":\"" peer "\"}],\"route\":[{\"target\":\"0.0.0.0\",\"mask\":0,\"nexthop\":\"198.51.100.1\",\"source\":\"0.0.0.0/0\"}],\"data\":{}}"
#define WISP(dev,ip) "{" BASE "\"interface\":\"wwan\",\"proto\":\"dhcp\",\"device\":\"" dev "\",\"l3_device\":\"" dev "\",\"ipv4-address\":[{\"address\":\"" ip "\",\"mask\":24}],\"route\":[{\"target\":\"0.0.0.0\",\"mask\":0,\"nexthop\":\"198.51.100.1\",\"source\":\"0.0.0.0/0\"}],\"data\":{\"dhcpserver\":\"198.51.100.1\",\"leasetime\":3600}}"
#define LAN STATIC("lan","br-lan","192.168.1.1","24")
#define SUB STATIC("subscriber","br-subscriber","10.77.30.1","24")
#define LOOP STATIC("loopback","lo","127.0.0.1","8")
#define START "{\"interface\":[" LOOP "," LAN "," SUB ","
static void mode(const char *s,nf_uplink m,const char *dev,int expected){
 nf_netifd_wan w;assert(nf_netifd_mode_parse(s,strlen(s),m,dev,0,&w)==expected);
 if(expected){assert(!strcmp(w.local,"198.51.100.20")&&!strcmp(w.gateway,"198.51.100.1"));
  if(m==NF_WIRED_PPPOE)assert(w.prefix==32&&!w.lease&&!w.server[0]);
  else assert(w.prefix==24&&w.lease==3600&&!strcmp(w.server,"198.51.100.1"));
 }else assert(!w.local[0]&&!w.lease);
}
int main(void){
 mode(PPP("pppoe-wan","198.51.100.1"),NF_WIRED_PPPOE,"pppoe-wan",1);
 mode(PPP("pppoe-wan","198.51.100.2"),NF_WIRED_PPPOE,"pppoe-wan",0);
 mode(PPP("pppoe-wan","192.168.1.1"),NF_WIRED_PPPOE,"pppoe-wan",0);
 mode(PPP("wrong","198.51.100.1"),NF_WIRED_PPPOE,"pppoe-wan",0);
 mode(PPP("pppoe-wan","198.51.100.1"),NF_WIRED_DHCP,"wan",0);
 mode(WISP("sta-test","198.51.100.20"),NF_WISP_DHCP,"sta-test",1);
 mode(WISP("sta-test","192.168.1.20"),NF_WISP_DHCP,"sta-test",0);
 mode(WISP("sta-test","198.51.100.20"),NF_WISP_DHCP,"sta-other",0);
 mode(WISP("br-lan","198.51.100.20"),NF_WISP_DHCP,"br-lan",0);
 const char *pp=START PPP("pppoe-wan","198.51.100.1") "]}";
 const char *wi=START WISP("sta-test","198.51.100.20") "]}";
 assert(nf_network_mode_inventory_parse(pp,strlen(pp),NF_WIRED_PPPOE,"pppoe-wan",0));
 assert(nf_network_mode_inventory_parse(wi,strlen(wi),NF_WISP_DHCP,"sta-test",0));
 assert(!nf_network_inventory_parse(pp,strlen(pp),0)&&!nf_network_inventory_parse(wi,strlen(wi),0));
 assert(!nf_network_mode_inventory_parse(wi,strlen(wi),NF_WISP_DHCP,"sta-test",1));
 puts("PASS: PPPoE peer and WISP trusted station DHCP schema, overlap, wrong-mode/device and exact logical inventory rejection");
 return 0;
}
