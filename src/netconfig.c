#include "netconfig.h"
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>
#define NF_LAN_IP "192.168.1.1"
#define NF_SUBSCRIBER_IP "10.77.30.1"
#define NF_GUEST_IP "10.77.31.1"
static int val(const char *s,size_t lo,size_t hi){if(!s)return 0;size_t n=strlen(s);if(n<lo||n>hi)return 0;for(size_t i=0;i<n;i++)if((unsigned char)s[i]<32||(unsigned char)s[i]==127||s[i]=='\''||s[i]=='\\')return 0;return 1;}
static int chan5(int c){return c==0||c==36||c==40||c==44||c==48||c==149||c==153||c==157||c==161;}
#define P(...) do{if(fprintf(out,__VA_ARGS__)<0)return 0;}while(0)
static int ap(FILE *out,const char *name,int radio,const char *network,const char *ssid,const char *key,int isolate){P("set wireless.%s=wifi-iface\nset wireless.%s.device='radio%d'\nset wireless.%s.mode='ap'\nset wireless.%s.network='%s'\nset wireless.%s.ssid='%s'\nset wireless.%s.encryption='%s'\nset wireless.%s.isolate='%d'\n",name,name,radio,name,name,network,name,ssid,name,key?"sae-mixed":"none",name,isolate);if(key)P("set wireless.%s.key='%s'\n",name,key);return 1;}
/* Fresh-install IPv4 pools only. Network/firewall/IPv6 qualification and
 * transactional publication are separate release gates. */
static int pool(FILE *out,const char *name,int start,int limit,const char *lease){
 P("set dhcp.%s=dhcp\nset dhcp.%s.interface='%s'\nset dhcp.%s.start='%d'\nset dhcp.%s.limit='%d'\nset dhcp.%s.leasetime='%s'\nset dhcp.%s.ignore='0'\n",name,name,name,name,start,name,limit,name,lease,name);
 return 1;
}
int nf_config_render(FILE *out,const nf_config *c){
 if(!out||!c||c->uplink<NF_WIRED_DHCP||c->uplink>NF_WISP_DHCP||!val(c->personal_ssid,1,32)||!val(c->personal_key,12,63)||!val(c->portal_ssid,1,32)||!strcmp(c->personal_ssid,c->portal_ssid)||c->guest<0||c->guest>1||c->channel24<0||c->channel24>11||!chan5(c->channel5))return 0;
 if(c->guest&&(!val(c->guest_ssid,1,32)||!val(c->guest_key,12,63)||!strcmp(c->guest_ssid,c->personal_ssid)||!strcmp(c->guest_ssid,c->portal_ssid)))return 0;
 if(c->uplink==NF_WIRED_PPPOE&&(!val(c->isp_user,1,128)||!val(c->isp_password,1,128)))return 0;
 if(c->uplink==NF_WISP_DHCP&&(c->wisp_radio<0||c->wisp_radio>1||!val(c->wisp_ssid,1,32)||!val(c->wisp_key,8,63)))return 0;
 /* Avoid self-association with an AP managed by this same router. */
 if(c->uplink==NF_WISP_DHCP&&(!strcmp(c->wisp_ssid,c->personal_ssid)||!strcmp(c->wisp_ssid,c->portal_ssid)||(c->guest&&!strcmp(c->wisp_ssid,c->guest_ssid))))return 0;
 P("# Private fresh-install staging only; no commit or reload\nset network.nf_subdev=device\nset network.nf_subdev.name='br-subscriber'\nset network.nf_subdev.type='bridge'\nadd_list network.nf_subdev.ports='lan1'\nadd_list network.nf_subdev.ports='lan2'\nset network.subscriber=interface\nset network.subscriber.device='br-subscriber'\nset network.subscriber.proto='static'\nset network.subscriber.ipaddr='" NF_SUBSCRIBER_IP "'\nset network.subscriber.netmask='255.255.255.0'\nset network.nf_landev=device\nset network.nf_landev.name='br-lan'\nset network.nf_landev.type='bridge'\nadd_list network.nf_landev.ports='lan3'\nadd_list network.nf_landev.ports='lan4'\nset network.lan=interface\nset network.lan.device='br-lan'\nset network.lan.proto='static'\nset network.lan.ipaddr='" NF_LAN_IP "'\nset network.lan.netmask='255.255.255.0'\n");
 if(c->guest)P("set network.nf_guestdev=device\nset network.nf_guestdev.name='br-guest'\nset network.nf_guestdev.type='bridge'\nset network.guest=interface\nset network.guest.device='br-guest'\nset network.guest.proto='static'\nset network.guest.ipaddr='" NF_GUEST_IP "'\nset network.guest.netmask='255.255.255.0'\n");
 if(c->uplink==NF_WISP_DHCP){P("set network.wwan=interface\nset network.wwan.proto='dhcp'\nset wireless.nf_sta=wifi-iface\nset wireless.nf_sta.device='radio%d'\nset wireless.nf_sta.mode='sta'\nset wireless.nf_sta.network='wwan'\nset wireless.nf_sta.ssid='%s'\nset wireless.nf_sta.encryption='psk2'\nset wireless.nf_sta.key='%s'\n",c->wisp_radio,c->wisp_ssid,c->wisp_key);}else{P("set network.wan=interface\nset network.wan.device='wan'\nset network.wan.proto='%s'\n",c->uplink==NF_WIRED_PPPOE?"pppoe":"dhcp");if(c->uplink==NF_WIRED_PPPOE)P("set network.wan.username='%s'\nset network.wan.password='%s'\n",c->isp_user,c->isp_password);}
 for(int r=0;r<2;r++){int channel=r?c->channel5:c->channel24;if(c->uplink==NF_WISP_DHCP&&r==c->wisp_radio)channel=0;if(channel)P("set wireless.radio%d.channel='%d'\n",r,channel);else P("set wireless.radio%d.channel='auto'\n",r);char n[24];snprintf(n,sizeof n,"nf_personal%d",r);if(!ap(out,n,r,"lan",c->personal_ssid,c->personal_key,0))return 0;snprintf(n,sizeof n,"nf_portal%d",r);if(!ap(out,n,r,"subscriber",c->portal_ssid,NULL,1))return 0;if(c->guest){snprintf(n,sizeof n,"nf_guest%d",r);if(!ap(out,n,r,"guest",c->guest_ssid,c->guest_key,1))return 0;}}
 /* All pools fit their fixed /24; .1 is the router, .255 broadcast.
  * Keep .2-.99 available for manually managed personal/guest infrastructure.
  * No guest pool when guest is disabled; this is not an incremental update. */
 if(!pool(out,"lan",100,150,"12h")||!pool(out,"subscriber",2,253,"1h")||(c->guest&&!pool(out,"guest",100,150,"1h")))return 0;
 return !ferror(out);
}

/* Host-order arithmetic. inet_pton rejects shorthand and trailing input. */
static int ipv4(const char *text,uint32_t *out){
 struct in_addr a;
 if(!text||inet_pton(AF_INET,text,&a)!=1)return 0;
 *out=ntohl(a.s_addr);
 return 1;
}
static int supported_unicast(uint32_t a){
 return (a>>24)!=0&&(a>>24)!=127&&(a>>24)<224&&(a>>16)!=0xa9fe;
}
nf_uplink_ipv4_result nf_config_check_uplink_ipv4(const char *address,int prefix,const char *peer,int guest){
 uint32_t ip,gw;
 if(prefix<1||prefix>32||(guest!=0&&guest!=1)||!ipv4(address,&ip)||!ipv4(peer,&gw)
    ||!supported_unicast(ip)||!supported_unicast(gw)||ip==gw)return NF_UPLINK_IPV4_INVALID;
 const uint32_t mask=UINT32_MAX<<(32-prefix);
 const uint32_t low=ip&mask,high=low|~mask;
 if(prefix<=30&&(ip==low||ip==high))return NF_UPLINK_IPV4_INVALID;
 const char *local[]={NF_LAN_IP,NF_SUBSCRIBER_IP,NF_GUEST_IP};
 for(int i=0;i<2+guest;i++){
  uint32_t router;
  if(!ipv4(local[i],&router))return NF_UPLINK_IPV4_INVALID;
  const uint32_t first=router&UINT32_C(0xffffff00),last=first|UINT32_C(255);
  if((low<=last&&first<=high)||(gw>=first&&gw<=last))return NF_UPLINK_IPV4_CONFLICT;
 }
 return NF_UPLINK_IPV4_CLEAR;
}
