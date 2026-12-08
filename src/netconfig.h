#ifndef NF_NETCONFIG_H
#define NF_NETCONFIG_H
#include <stdio.h>
typedef enum { NF_WIRED_DHCP, NF_WIRED_PPPOE, NF_WISP_DHCP } nf_uplink;
typedef struct {nf_uplink uplink;const char *personal_ssid,*personal_key,*portal_ssid,*guest_ssid,*guest_key,*isp_user,*isp_password,*wisp_ssid,*wisp_key;int guest,wisp_radio,channel24,channel5;} nf_config;
/* Render private candidate UCI batch, no commit, reload or process invocation.
 * Fresh install only: assumes radio0=2.4GHz, radio1=5GHz; verify on target. */
int nf_config_render(FILE *out,const nf_config *c);
/* Read-only preflight of a trusted, observed upstream IPv4 address/prefix and
 * gateway or point-to-point peer. No route lookup, configuration or I/O.
 * CLEAR is only a local-subnet overlap result, not permission to activate. */
typedef enum { NF_UPLINK_IPV4_INVALID=0, NF_UPLINK_IPV4_CONFLICT, NF_UPLINK_IPV4_CLEAR } nf_uplink_ipv4_result;
nf_uplink_ipv4_result nf_config_check_uplink_ipv4(const char *address,int prefix,const char *peer,int guest);
#endif
