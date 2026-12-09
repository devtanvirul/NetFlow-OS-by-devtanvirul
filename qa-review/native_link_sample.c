/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "native_link_sample.h"
#include "review_json_keys.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <net/if_arp.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
static int before(int64_t end){
 struct timespec t;
 return !clock_gettime(CLOCK_MONOTONIC,&t)&&(int64_t)t.tv_sec*1000+t.tv_nsec/1000000<end;
}
static json_object *get(json_object *o,const char *k,enum json_type type){
 json_object *v=NULL;
 return json_object_object_get_ex(o,k,&v)&&json_object_is_type(v,type)?v:NULL;
}
static int eq(json_object *o,const char *k,const char *s){
 json_object *v=get(o,k,json_type_string);
 return v&&(size_t)json_object_get_string_len(v)==strlen(s)&&!strcmp(json_object_get_string(v),s);
}
static int flag(json_object *o,const char *k,int b){
 json_object *v=get(o,k,json_type_boolean);return v&&json_object_get_boolean(v)==b;
}
static int name_ok(const char *s){
 size_t n=strnlen(s,IF_NAMESIZE);
 if(!n||n>=IF_NAMESIZE||!isalnum((unsigned char)s[0])||
    !strcmp(s,"lo")||!strcmp(s,"wan")||!strncmp(s,"lan",3)||!strncmp(s,"br-",3)||!strcmp(s,"pppoe-wan"))return 0;
 for(size_t i=0;i<n;i++)if(!isalnum((unsigned char)s[i])&&s[i]!='_'&&s[i]!='-'&&s[i]!='.')return 0;
 return 1;
}
static int network(json_object *cfg,const char *want){
 json_object *a=get(cfg,"network",json_type_array);
 if(!a||json_object_array_length(a)!=1)return 0;
 json_object *v=json_object_array_get_idx(a,0);
 return json_object_is_type(v,json_type_string)&&(size_t)json_object_get_string_len(v)==strlen(want)&&
        !strcmp(json_object_get_string(v),want);
}
static int no_children(json_object *o,const char *k){
 json_object *v=NULL;
 return !json_object_object_get_ex(o,k,&v)||(json_object_is_type(v,json_type_array)&&!json_object_array_length(v));
}
/* Accept only an explicit reported config channel matching intent.
 * Integer channels or the exact string "auto"/canonical decimal are
 * supported; missing or unexpected types are unqualified. This is
 * reported configuration, not measured RF channel or regulatory proof. */
static int reported_channel(json_object *radio,int wanted){
 json_object *cfg=get(radio,"config",json_type_object),*v=NULL;
 if(!cfg||!json_object_object_get_ex(cfg,"channel",&v)||!v)return 0;
 if(json_object_is_type(v,json_type_int))return wanted>0&&json_object_get_int64(v)==wanted;
 if(!json_object_is_type(v,json_type_string))return 0;
 char expected[8];
 if(!wanted)strcpy(expected,"auto");
 else if(snprintf(expected,sizeof expected,"%d",wanted)<=0)return 0;
 return eq(cfg,"channel",expected);
}
static int wireless_parse(const char *data,size_t len,nf_uplink mode,int guest,const nf_wireless_intent *intent,nf_wireless_map *out){
 if(!out)return 0;
 memset(out,0,sizeof *out);
 if(!data||!len||len>65536||memchr(data,0,len)||(guest!=0&&guest!=1)||
    (mode!=NF_WIRED_DHCP&&mode!=NF_WIRED_PPPOE&&mode!=NF_WISP_DHCP))return 0;
 size_t lex=0,parsed=0;if(!lexical_keys(data,len,&lex))return 0;
 struct json_tokener *tok=json_tokener_new_ex(16);if(!tok)return 0;
 json_tokener_set_flags(tok,JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
 json_object *root=json_tokener_parse_ex(tok,data,(int)len);
 unsigned seen=0;int ok=0;nf_wireless_map map={0};
 if(!root||json_tokener_get_error(tok)!=json_tokener_success||json_tokener_get_parse_end(tok)!=len||
    !json_object_is_type(root,json_type_object)||json_object_object_length(root)!=2||
    !tree_keys(root,0,&parsed)||parsed!=lex)goto done;
 for(unsigned radio=0;radio<2;radio++){
  json_object *r=get(root,radio?"radio1":"radio0",json_type_object),*list;
  if(!r||!flag(r,"up",1)||!flag(r,"pending",0)||!flag(r,"disabled",0)||
     !flag(r,"retry_setup_failed",0)||!(list=get(r,"interfaces",json_type_array))||
     json_object_array_length(list)>4||(intent&&!reported_channel(r,intent->channel[radio])))goto done;
  for(size_t i=0;i<json_object_array_length(list);i++){
   json_object *v=json_object_array_get_idx(list,i),*cfg,*name;
   if(!json_object_is_type(v,json_type_object)||!(cfg=get(v,"config",json_type_object))||
      !(name=get(v,"ifname",json_type_string))||!no_children(v,"vlans")||!no_children(v,"stations"))goto done;
   const char *n=json_object_get_string(name);
   if(!n||(size_t)json_object_get_string_len(name)!=strlen(n)||!name_ok(n))goto done;
   unsigned k=6;
   const char *const sections[]={"nf_personal0","nf_personal1","nf_portal0","nf_portal1","nf_guest0","nf_guest1"};
   const char *const networks[]={"lan","lan","subscriber","subscriber","guest","guest"};
   for(unsigned x=0;x<6;x++)if(eq(v,"section",sections[x])){k=x;break;}
   if(k==6){
    if(mode!=NF_WISP_DHCP||!eq(v,"section","nf_sta")||!eq(cfg,"mode","sta")||!network(cfg,"wwan"))goto done;
   }else if(k%2!=radio||(k>=4&&!guest)||!eq(cfg,"mode","ap")||!network(cfg,networks[k]))goto done;
   if(intent){
    if(!eq(cfg,"ssid",intent->ssid[k==6?3:k/2])||
       !eq(cfg,"encryption",k==6?"psk2":k==2||k==3?"none":"sae-mixed")||
       (k==6?intent->station_radio!=(int)radio:!flag(cfg,"isolate",k>=2)))goto done;
   }
   if(seen&(1u<<k))goto done;
   for(unsigned x=0;x<6;x++)if(!strcmp(map.ap[x],n))goto done;
   if(!strcmp(map.station,n))goto done;
   strcpy(k==6?map.station:map.ap[k],n);seen|=1u<<k;
  }
 }
 if(seen!=((guest?63u:15u)|(mode==NF_WISP_DHCP?64u:0u)))goto done;
 *out=map;ok=1;
 done:if(root)json_object_put(root);json_tokener_free(tok);return ok;
}
int nf_wireless_map_parse(const char *data,size_t len,nf_uplink mode,int guest,nf_wireless_map *out){
 return wireless_parse(data,len,mode,guest,NULL,out);
}
int nf_wireless_map_parse_bound(const char *data,size_t len,nf_uplink mode,int guest,const nf_wireless_intent *intent,nf_wireless_map *out){
 if(!intent){if(out)memset(out,0,sizeof *out);return 0;}
 for(unsigned i=0;i<4;i++)if(!memchr(intent->ssid[i],0,sizeof intent->ssid[i])){if(out)memset(out,0,sizeof *out);return 0;}
 if(!intent->ssid[0][0]||!intent->ssid[1][0]||
    (!!intent->ssid[2][0]!=!!guest)||
    (mode==NF_WISP_DHCP?(!intent->ssid[3][0]||intent->station_radio<0||intent->station_radio>1||
     intent->channel[intent->station_radio]!=0):(intent->ssid[3][0]||intent->station_radio!=-1))||
    intent->channel[0]<0||intent->channel[0]>11||intent->channel[1]<0||intent->channel[1]>161){
  if(out)memset(out,0,sizeof *out);
  return 0;
 }
 return wireless_parse(data,len,mode,guest,intent,out);
}
static int sample_link(const char *name,int ppp,int radio,int64_t end,unsigned *index){
 if(!before(end)||(!ppp&&!name_ok(name)))return 0;
 int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);if(fd<0)return 0;
 struct ifreq q={0};strcpy(q.ifr_name,name);
 int ok=!ioctl(fd,SIOCGIFINDEX,&q)&&q.ifr_ifindex>0;
 unsigned first=ok?(unsigned)q.ifr_ifindex:0;
 ok=ok&&!ioctl(fd,SIOCGIFFLAGS,&q)&&(q.ifr_flags&IFF_UP)&&(q.ifr_flags&IFF_RUNNING)&&
    (!!(q.ifr_flags&IFF_POINTOPOINT)==!!ppp)&&!ioctl(fd,SIOCGIFHWADDR,&q)&&
    q.ifr_hwaddr.sa_family==(ppp?ARPHRD_PPP:ARPHRD_ETHER);
 if(ok&&radio){
  char path[96];struct stat st;struct statfs fs;
  int n=snprintf(path,sizeof path,"/sys/class/net/%s/phy80211",name);
  ok=n>0&&(size_t)n<sizeof path&&!stat(path,&st)&&S_ISDIR(st.st_mode)&&
     !statfs(path,&fs)&&fs.f_type==SYSFS_MAGIC;
 }
 ok=ok&&!ioctl(fd,SIOCGIFINDEX,&q)&&(unsigned)q.ifr_ifindex==first&&before(end);
 close(fd);if(ok)*index=first;return ok;
}
int nf_wireless_links_sample(const nf_wireless_map *m,nf_uplink mode,int guest,int64_t end){
 if(!m||(guest!=0&&guest!=1)||(mode!=NF_WIRED_DHCP&&mode!=NF_WIRED_PPPOE&&mode!=NF_WISP_DHCP))return 0;
 unsigned a[7]={0},b[7]={0},count=guest?6:4;
 for(unsigned pass=0;pass<2;pass++){
  unsigned *v=pass?b:a;
  for(unsigned i=0;i<count;i++)if(!sample_link(m->ap[i],0,1,end,&v[i]))return 0;
  if(mode==NF_WISP_DHCP&&!sample_link(m->station,0,1,end,&v[6]))return 0;
 }
 return !memcmp(a,b,sizeof a)&&before(end);
}
static int hexval(unsigned char ch){
 if(ch>='0'&&ch<='9')return ch-'0';
 if(ch>='a'&&ch<='f')return ch-'a'+10;
 if(ch>='A'&&ch<='F')return ch-'A'+10;
 return -1;
}
int nf_pppoe_session_parse(const char *data,size_t len,unsigned char out[10]){
 if(!out)return 0;
 memset(out,0,10);
 static const char header[]="Id Address Device\n";
 if(!data||len<=sizeof header-1||len>256||memchr(data,0,len)||memcmp(data,header,sizeof header-1))return 0;
 const char *p=data+sizeof header-1,*end=data+len;
 unsigned char v[10]={0};
 if(end-p<8+1+17+1+3+1)return 0;
 unsigned nonzero=0;
 for(unsigned i=0;i<4;i++){
  int a=hexval((unsigned char)*p++),b=hexval((unsigned char)*p++);
  if(a<0||b<0)return 0;
  v[i]=(unsigned char)(a*16+b);nonzero|=v[i];
 }
 if(!nonzero||*p++!=' ')return 0;
 nonzero=0;
 for(unsigned i=0;i<6;i++){
  int a=hexval((unsigned char)*p++),b=hexval((unsigned char)*p++);
  if(a<0||b<0||(i<5&&*p++!=':'))return 0;
  v[4+i]=(unsigned char)(a*16+b);nonzero|=v[4+i];
 }
 if(!nonzero||(v[4]&1)||p==end||*p!=' ')return 0;
 while(p<end&&*p==' ')p++;
 if(end-p!=4||memcmp(p,"wan\n",4))return 0;
 memcpy(out,v,10);return 1;
}
static int session(unsigned char out[10],int64_t end){
 if(!before(end))return 0;
 int fd=open("/proc/net/pppoe",O_RDONLY|O_CLOEXEC|O_NONBLOCK);
 if(fd<0)return 0;
 struct statfs fs;char buf[257];size_t n=0;int ok=!fstatfs(fd,&fs)&&fs.f_type==PROC_SUPER_MAGIC;
 while(ok&&n<sizeof buf){
  if(!before(end)){ok=0;break;}
  ssize_t got=read(fd,buf+n,sizeof buf-n);
  if(got<0){ok=0;break;}
  if(!got)break;
  n+=(size_t)got;
 }
 close(fd);return ok&&n<sizeof buf&&nf_pppoe_session_parse(buf,n,out)&&before(end);
}
int nf_pppoe_link_sample(int64_t end){
 unsigned a=0,b=0;unsigned char x[10],y[10];
 return sample_link("pppoe-wan",1,0,end,&a)&&session(x,end)&&session(y,end)&&
        sample_link("pppoe-wan",1,0,end,&b)&&a==b&&!memcmp(x,y,sizeof x)&&before(end);
}
