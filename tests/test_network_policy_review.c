/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "network_policy_review.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define BASE "\"up\":true,\"pending\":false,\"available\":true,\"dynamic\":false,\"ipv6-address\":[],\"ipv6-prefix\":[],\"ipv6-prefix-assignment\":[],\"inactive\":{\"ipv4-address\":[],\"ipv6-address\":[],\"route\":[]},"
#define STATIC(name,dev,ip,mask) "{" BASE "\"interface\":\"" name "\",\"proto\":\"static\",\"device\":\"" dev "\",\"l3_device\":\"" dev "\",\"ipv4-address\":[{\"address\":\"" ip "\",\"mask\":" mask "}],\"route\":[]}"
#define WAN "{" BASE "\"interface\":\"wan\",\"proto\":\"dhcp\",\"device\":\"wan\",\"l3_device\":\"wan\",\"ipv4-address\":[{\"address\":\"198.51.100.20\",\"mask\":24}],\"route\":[{\"target\":\"0.0.0.0\",\"mask\":0,\"nexthop\":\"198.51.100.1\",\"source\":\"198.51.100.20/32\"}],\"data\":{\"dhcpserver\":\"198.51.100.1\",\"leasetime\":3600}}"
#define LOOP STATIC("loopback","lo","127.0.0.1","8")
#define LAN STATIC("lan","br-lan","192.168.1.1","24")
#define SUB STATIC("subscriber","br-subscriber","10.77.30.1","24")
#define GUEST STATIC("guest","br-guest","10.77.31.1","24")
#define START "{\"interface\":[" LOOP "," WAN "," LAN ","
#define FW "firewall.@defaults[0]=defaults\nfirewall.@defaults[0].flow_offloading='0'\nfirewall.@defaults[0].flow_offloading_hw='0'\nfirewall.@defaults[0].auto_includes='1'\n"
static void net(const char *s,int g,int ok){assert(nf_network_inventory_parse(s,strlen(s),g)==ok);}
static void fw(const char *s,int ok){assert(nf_offload_config_parse(s,strlen(s))==ok);}
int main(void){
 net(START SUB "]}",0,1);net(START SUB "," GUEST "]}",1,1);
 net(START SUB "," GUEST "]}",0,0);net(START SUB "]}",1,0);
 net(START SUB "," STATIC("wan6","wan","198.51.100.5","24") "]}",1,0);
 net(START STATIC("subscriber","br-lan","10.77.30.1","24") "]}",0,0);
 net(START LAN "]}",0,0);
 char changed[8192]=START SUB "]}";
 char *p=strstr(changed,"\"ipv6-prefix\":[]");assert(p);
 char rest[8192];strcpy(rest,p+strlen("\"ipv6-prefix\":[]"));
 strcpy(p,"\"ipv6-prefix\":[{\"address\":\"fd00::\",\"mask\":64}]");strcat(p,rest);
 net(changed,0,0);
 fw(FW,1);fw(FW "firewall.@zone[0]=zone\n",1);
 fw(FW "firewall.@defaults[1]=defaults\n",0);
 fw(FW "firewall.@defaults[0].flow_offloading='0'\n",0);
 fw("firewall.@defaults[0]=defaults\nfirewall.@defaults[0].flow_offloading='1'\nfirewall.@defaults[0].flow_offloading_hw='0'\nfirewall.@defaults[0].auto_includes='1'\n",0);
 fw("firewall.@defaults[0]=defaults\nfirewall.@defaults[0].flow_offloading='0'\nfirewall.@defaults[0].auto_includes='1'\n",0);
 puts("PASS: exact wired inventory, guest/unknown interface, IPv6 prefix and offload configuration rejection");
 return 0;
}
