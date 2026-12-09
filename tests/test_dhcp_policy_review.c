/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "network_policy_review.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define GLOBAL "dhcp.@dnsmasq[0]=dnsmasq\ndhcp.@dnsmasq[0].nonwildcard='1'\ndhcp.@dnsmasq[0].localservice='1'\ndhcp.@dnsmasq[0].authoritative='1'\ndhcp.odhcpd=odhcpd\ndhcp.odhcpd.maindhcp='0'\n"
#define POOL(n,start,limit,lease) "dhcp." n "=dhcp\ndhcp." n ".interface='" n "'\ndhcp." n ".start='" start "'\ndhcp." n ".limit='" limit "'\ndhcp." n ".leasetime='" lease "'\ndhcp." n ".ignore='0'\ndhcp." n ".dhcpv4='server'\ndhcp." n ".ra='disabled'\ndhcp." n ".dhcpv6='disabled'\ndhcp." n ".ndp='disabled'\n"
#define WAN "dhcp.wan=dhcp\ndhcp.wan.interface='wan'\ndhcp.wan.ignore='1'\ndhcp.wan.dhcpv4='disabled'\ndhcp.wan.ra='disabled'\ndhcp.wan.dhcpv6='disabled'\ndhcp.wan.ndp='disabled'\n"
#define VALID GLOBAL POOL("lan","100","150","12h") POOL("subscriber","2","253","1h") WAN
#define GUEST POOL("guest","100","150","1h")
static void check(const char *s,int g,int ok){assert(nf_dhcp_policy_parse(s,strlen(s),g)==ok);}
static void change(const char *key,const char *value){
 char b[4096]=VALID,rest[4096];char *p=strstr(b,key);assert(p);
 char *nl=strchr(p,'\n');assert(nl);strcpy(rest,nl+1);*p=0;
 strcat(b,value);strcat(b,rest);check(b,0,0);
}
int main(void){
 check(VALID,0,1);check(VALID GUEST,1,1);
 check(VALID,1,0);check(VALID GUEST,0,0);
 check(VALID "dhcp.rogue=dhcp\n",0,0);
 check(VALID "dhcp.lan.dhcp_option='3,198.51.100.1'\n",0,0);
 check(VALID "dhcp.lan.ignore='0'\n",0,0);
 check(VALID "dhcp.@dnsmasq[1]=dnsmasq\n",0,0);
 change("dhcp.lan.ra='disabled'","dhcp.lan.ra='server'\n");
 change("dhcp.lan.dhcpv6='disabled'","dhcp.lan.dhcpv6='relay'\n");
 change("dhcp.subscriber.ndp='disabled'","dhcp.subscriber.ndp='relay'\n");
 change("dhcp.wan.ignore='1'","dhcp.wan.ignore='0'\n");
 change("dhcp.subscriber.limit='253'","dhcp.subscriber.limit='254'\n");
 change("dhcp.odhcpd.maindhcp='0'","dhcp.odhcpd.maindhcp='1'\n");
 change("dhcp.@dnsmasq[0].nonwildcard='1'","dhcp.@dnsmasq[0].nonwildcard='0'\n");
 change("dhcp.lan.dhcpv6='disabled'","");
 puts("PASS: explicit DHCP pool and RA/DHCPv6/NDP policy; unsafe WAN, extra pools/options, missing and duplicate settings rejected");
 return 0;
}
