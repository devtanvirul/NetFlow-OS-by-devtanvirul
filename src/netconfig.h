#ifndef NF_NETCONFIG_H
#define NF_NETCONFIG_H
#include <stdio.h>
typedef enum { NF_WIRED_DHCP, NF_WIRED_PPPOE, NF_WISP_DHCP } nf_uplink;
typedef struct {nf_uplink uplink;const char *personal_ssid,*personal_key,*portal_ssid,*guest_ssid,*guest_key,*isp_user,*isp_password,*wisp_ssid,*wisp_key;int guest,wisp_radio,channel24,channel5;} nf_config;
/* Render private candidate UCI batch, no commit, reload or process invocation.
 * Fresh install only: assumes radio0=2.4GHz, radio1=5GHz; verify on target. */
int nf_config_render(FILE *out,const nf_config *c);
#endif
