/* Synthetic lab input only. Not a production configuration executable. */
#include "netconfig.h"
#include <string.h>
int main(int argc,char **argv){
 if(argc!=3||strlen(argv[2])!=1||(argv[2][0]!='0'&&argv[2][0]!='1'))return 2;
 nf_config c={.personal_ssid="Fixture Personal",.personal_key="fixture-personal-key",
  .portal_ssid="Fixture Portal",.guest_ssid="Fixture Guest",.guest_key="fixture-guest-key",
  .isp_user="fixture-isp",.isp_password="fixture-isp-password",.wisp_ssid="Fixture Upstream",
  .wisp_key="fixture-wisp-key",.channel24=6,.channel5=36,.wisp_radio=1,.guest=argv[2][0]-'0'};
 if(!strcmp(argv[1],"dhcp"))c.uplink=NF_WIRED_DHCP;
 else if(!strcmp(argv[1],"pppoe"))c.uplink=NF_WIRED_PPPOE;
 else if(!strcmp(argv[1],"wisp"))c.uplink=NF_WISP_DHCP;
 else return 2;
 return nf_config_render(stdout,&c)&&!fflush(stdout)?0:1;
}
