/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Synthetic fixture only. Output is parsed as data, never passed to UCI. */
#include "netconfig.h"
#include <string.h>
int main(int argc,char **argv){
 if(argc!=2||(strcmp(argv[1],"0")&&strcmp(argv[1],"1")))return 2;
 nf_config c={.uplink=NF_WIRED_DHCP,.guest=argv[1][0]=='1',
  .personal_ssid="lab-personal",.personal_key="fixture-not-a-secret",
  .portal_ssid="lab-subscriber",.guest_ssid="lab-guest",
  .guest_key="fixture-guest-key"};
 return nf_config_render(stdout,&c)?0:1;
}
