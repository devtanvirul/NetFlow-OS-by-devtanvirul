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
