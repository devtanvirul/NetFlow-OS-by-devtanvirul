/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "snapshot_profile.h"
#include <string.h>
typedef struct {const char *p;size_t n;} word;
static int eq(word w,const char *s){return strlen(s)==w.n&&!memcmp(w.p,s,w.n);}
static int space(char c){return c==' '||c=='\t';}
/* Deliberately do not implement shell or general UCI escaping. Only one
 * literal token or one simple quoted token; no commands, concatenation,
 * inline comments, NUL, controls or backslash. */
static int token(const char **p,const char *end,word *w){
 while(*p<end&&space(**p))++*p;
 if(*p==end)return 0;
 char quote=**p=='\''||**p=='"'?*(*p)++:0;
 const char *start=*p;
 while(*p<end){
  unsigned char ch=(unsigned char)**p;
  if(quote?ch==(unsigned char)quote:space((char)ch))break;
  if(ch<32||ch==127||ch=='\\'||(!quote&&(ch=='\''||ch=='"'||ch=='#'||ch==';')))return -1;
  ++*p;
 }
 w->p=start;w->n=(size_t)(*p-start);
 if(!w->n||w->n>128)return -1;
 if(quote){if(*p==end)return -1;++*p;if(*p<end&&!space(**p))return -1;}
 return 1;
}
enum { LOOP,LANDEV,SUBDEV,GUESTDEV,LAN,SUB,GUEST,WAN,WWAN,COUNT };
static const char *const sections[COUNT]={"loopback","nf_landev","nf_subdev","nf_guestdev","lan","subscriber","guest","wan","wwan"};
static const char *const devices[COUNT]={"lo","br-lan","br-subscriber","br-guest","br-lan","br-subscriber","br-guest","wan",NULL};
static const char *const addresses[COUNT]={"127.0.0.1",NULL,NULL,NULL,"192.168.1.1","10.77.30.1","10.77.31.1",NULL,NULL};
int nf_snapshot_profile_parse(const char *data,size_t len,nf_snapshot_profile *out){
 if(!out)return 0;
 *out=(nf_snapshot_profile){NF_WIRED_DHCP,0};
 if(!data||!len||len>65536||memchr(data,0,len))return 0;
 unsigned seen=0,opts[COUNT]={0},ports[COUNT]={0},lines=0;
 int section=-1;nf_uplink mode=NF_WIRED_DHCP;
 const char *p=data,*end=data+len;
 while(p<end){
  const char *nl=memchr(p,'\n',(size_t)(end-p));
  if(!nl||++lines>1024||nl-p>1024)return 0;
  const char *q=p;while(q<nl&&space(*q))q++;
  p=nl+1;
  if(q==nl||*q=='#')continue;
  word a,b,c,d;
  if(token(&q,nl,&a)!=1||token(&q,nl,&b)!=1||token(&q,nl,&c)!=1||token(&q,nl,&d)!=0)return 0;
  if(eq(a,"config")){
   unsigned k=0;while(k<COUNT&&!eq(c,sections[k]))k++;
   if(k==COUNT||(seen&(1u<<k))||!eq(b,k>=LANDEV&&k<=GUESTDEV?"device":"interface"))return 0;
   section=(int)k;seen|=1u<<k;continue;
  }
  if(section<0)return 0;
  unsigned k=(unsigned)section,bit=0;
  if(eq(a,"list")){
   if(k!=LANDEV&&k!=SUBDEV)return 0;
   if(!eq(b,"ports"))return 0;
   unsigned port=eq(c,k==LANDEV?"lan3":"lan1")?1u:eq(c,k==LANDEV?"lan4":"lan2")?2u:0;
   if(!port||(ports[k]&port))return 0;
   ports[k]|=port;continue;
  }
  if(!eq(a,"option"))return 0;
  if(k>=LANDEV&&k<=GUESTDEV){
   if(eq(b,"name")&&eq(c,devices[k]))bit=1;
   else if(eq(b,"type")&&eq(c,"bridge"))bit=2;
  }else if(k==WAN||k==WWAN){
   if(k==WAN&&eq(b,"device")&&eq(c,"wan"))bit=1;
   else if(eq(b,"proto")){
    if(eq(c,"dhcp"))mode=k==WWAN?NF_WISP_DHCP:NF_WIRED_DHCP;
    else if(k==WAN&&eq(c,"pppoe"))mode=NF_WIRED_PPPOE;
    else return 0;
    bit=2;
   }else if(k==WAN&&eq(b,"username"))bit=4;
   else if(k==WAN&&eq(b,"password"))bit=8;
  }else{
   if(eq(b,"device")&&eq(c,devices[k]))bit=1;
   else if(eq(b,"proto")&&eq(c,"static"))bit=2;
   else if(eq(b,"ipaddr")&&eq(c,addresses[k]))bit=4;
   else if(eq(b,"netmask")&&eq(c,k==LOOP?"255.0.0.0":"255.255.255.0"))bit=8;
  }
  if(!bit||(opts[k]&bit))return 0;
  opts[k]|=bit;
 }
 int guest=(seen&(1u<<GUEST))!=0;
 unsigned required=(1u<<LOOP)|(1u<<LANDEV)|(1u<<SUBDEV)|(1u<<LAN)|(1u<<SUB)|
   (guest?((1u<<GUEST)|(1u<<GUESTDEV)):0)|
   (mode==NF_WISP_DHCP?(1u<<WWAN):(1u<<WAN));
 if(seen!=required)return 0;
 for(unsigned k=0;k<COUNT;k++)if(seen&(1u<<k)){
  unsigned mask=k>=LANDEV&&k<=GUESTDEV?3u:k==WWAN?2u:k==WAN?(mode==NF_WIRED_PPPOE?15u:3u):15u;
  if(opts[k]!=mask)return 0;
 }
 if(ports[LANDEV]!=3||ports[SUBDEV]!=3)return 0;
 *out=(nf_snapshot_profile){mode,guest};return 1;
}

/* Match the setup renderer's literal constraints. No quote/backslash
 * escapes and no control bytes; never copy credential values. */
static int setup_literal(word w){
 for(size_t i=0;i<w.n;i++){
  unsigned char c=(unsigned char)w.p[i];
  if(c<32||c==127||c=='\''||c=='\\')return 0;
 }
 return 1;
}
static int radio_channel(word w,unsigned radio,int *out){
 if(eq(w,"auto")){*out=0;return 1;}
 if(!w.n||w.n>3||w.p[0]=='0')return 0;
 unsigned n=0;
 for(size_t i=0;i<w.n;i++){if(w.p[i]<'0'||w.p[i]>'9')return 0;n=n*10u+(unsigned)(w.p[i]-'0');}
 if(radio?(n!=36&&n!=40&&n!=44&&n!=48&&n!=149&&n!=153&&n!=157&&n!=161):(n<1||n>11))return 0;
 *out=(int)n;return 1;
}
static int word_same(word a,word b){return a.n==b.n&&a.n&&!memcmp(a.p,b.p,a.n);}
int nf_wireless_intent_parse(const char *data,size_t len,nf_uplink mode,int guest,nf_wireless_intent *out){
 if(!out)return 0;
 memset(out,0,sizeof *out);out->station_radio=-1;
 if(!data||!len||len>65536||memchr(data,0,len)||(guest!=0&&guest!=1)||
    (mode!=NF_WIRED_DHCP&&mode!=NF_WIRED_PPPOE&&mode!=NF_WISP_DHCP))return 0;
 const char *const names[]={"nf_personal0","nf_personal1","nf_portal0","nf_portal1","nf_guest0","nf_guest1","nf_sta","radio0","radio1"};
 const char *const zones[]={"lan","lan","subscriber","subscriber","guest","guest","wwan"};
 unsigned seen=0,opts[9]={0},lines=0;
 word ssid[7]={0},key[7]={0};
 int section=-1,station=-1,channels[2]={-1,-1};
 const char *p=data,*end=data+len;
 while(p<end){
  const char *nl=memchr(p,'\n',(size_t)(end-p));
  if(!nl||++lines>1024||nl-p>1024)return 0;
  const char *q=p;while(q<nl&&space(*q))q++;
  p=nl+1;if(q==nl||*q=='#')continue;
  word a,b,c,d;
  if(token(&q,nl,&a)!=1||token(&q,nl,&b)!=1||token(&q,nl,&c)!=1||token(&q,nl,&d)!=0)return 0;
  if(eq(a,"config")){
   unsigned k=0;while(k<9&&!eq(c,names[k]))k++;
   if(k==9||(seen&(1u<<k))||!eq(b,k>=7?"wifi-device":"wifi-iface"))return 0;
   section=(int)k;seen|=1u<<k;continue;
  }
  if(section<0||!eq(a,"option"))return 0;
  unsigned k=(unsigned)section,bit=0;
  if(k>=7){
   const char *const ro[]={"type","path","band","channel","htmode","disabled","country","cell_density","macaddr","phy"};
   for(unsigned i=0;i<10;i++)if(eq(b,ro[i])){bit=1u<<i;break;}
   if(eq(b,"disabled")&&!eq(c,"0"))return 0;
   if(eq(b,"type")&&!eq(c,"mac80211"))return 0;
   if(eq(b,"channel")&&!radio_channel(c,k-7,&channels[k-7]))return 0;
  }else if(eq(b,"device")){
   if(k==6){if(eq(c,"radio0"))station=0;else if(eq(c,"radio1"))station=1;else return 0;}
   else if(!eq(c,k%2?"radio1":"radio0"))return 0;
   bit=1;
  }else if(eq(b,"mode")&&eq(c,k==6?"sta":"ap"))bit=2;
  else if(eq(b,"network")&&eq(c,zones[k]))bit=4;
  else if(eq(b,"ssid")&&c.n<=32&&setup_literal(c)){ssid[k]=c;bit=8;}
  else if(eq(b,"encryption")&&eq(c,k==6?"psk2":k==2||k==3?"none":"sae-mixed"))bit=16;
  else if(k<6&&eq(b,"isolate")&&eq(c,k<2?"0":"1"))bit=32;
  else if(k!=2&&k!=3&&eq(b,"key")&&c.n>=(k==6?8u:12u)&&c.n<=63&&setup_literal(c)){key[k]=c;bit=64;}
  if(!bit||(opts[k]&bit))return 0;
  opts[k]|=bit;
 }
 unsigned required=384u|(guest?63u:15u)|(mode==NF_WISP_DHCP?64u:0u);
 if(seen!=required)return 0;
 for(unsigned k=0;k<7;k++)if(seen&(1u<<k)){
  unsigned need=k==6?95u:k==2||k==3?63u:127u;
  if(opts[k]!=need)return 0;
 }
 for(unsigned k=0;k<(guest?6u:4u);k+=2){
  if(!word_same(ssid[k],ssid[k+1])||(k!=2&&!word_same(key[k],key[k+1])))return 0;
 }
 /* The renderer always emits both channels. An upstream station radio
  * must remain automatic; do not alter an unsupported snapshot. */
 if(!(opts[7]&1)||!(opts[8]&1)||channels[0]<0||channels[1]<0)return 0;
 if(mode==NF_WISP_DHCP&&(station<0||channels[station]!=0))return 0;
 unsigned ids[]={0,2,4,6};
 for(unsigned i=0;i<4;i++){
  unsigned k=ids[i];if(!(seen&(1u<<k)))continue;
  for(unsigned v=0;v<i;v++)if(word_same(ssid[k],ssid[ids[v]]))return 0;
 }
 for(unsigned i=0;i<4;i++){
  unsigned k=ids[i];if(seen&(1u<<k))memcpy(out->ssid[i],ssid[k].p,ssid[k].n);
 }
 out->station_radio=station;out->channel[0]=channels[0];out->channel[1]=channels[1];return 1;
}

/* Narrow committed UCI firewall syntax. Require exactly one anonymous
 * defaults section and explicit safe settings; never consult UCI deltas.
 * Other firewall rules are independently qualified. No writes. */
int nf_committed_offload_parse(const char *data,size_t len){
 if(!data||!len||len>65536||memchr(data,0,len))return 0;
 unsigned lines=0,defaults=0,mask=0;int section=0;
 const char *const names[]={"flow_offloading","flow_offloading_hw","auto_includes"};
 const char *const values[]={"0","0","1"};
 const char *q=data,*end=data+len;
 while(q<end){
  const char *nl=memchr(q,'\n',(size_t)(end-q));
  if(!nl||++lines>4096||nl-q>1024)return 0;
  const char *at=q;q=nl+1;
  while(at<nl&&space(*at))at++;
  if(at==nl||*at=='#')continue;
  word a,b,c,d;
  if(token(&at,nl,&a)!=1||token(&at,nl,&b)!=1)return 0;
  int third=token(&at,nl,&c);
  if(third<0||token(&at,nl,&d)!=0)return 0;
  if(eq(a,"config")){
   if(eq(b,"defaults")){
    if(third||defaults++)return 0;
    section=1;
   }else section=2;
   continue;
  }
  if(!section||third!=1||(!eq(a,"option")&&!eq(a,"list")))return 0;
  for(unsigned i=0;i<3;i++)if(eq(b,names[i])){
   if(section!=1||!eq(a,"option")||(mask&(1u<<i))||!eq(c,values[i]))return 0;
   mask|=1u<<i;
  }
 }
 return defaults==1&&mask==7;
}
