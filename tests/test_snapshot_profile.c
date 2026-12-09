/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "snapshot_profile.h"
#include "config_journal.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
static const char base[]=
 "config interface 'loopback'\n option device 'lo'\n option proto 'static'\n option ipaddr '127.0.0.1'\n option netmask '255.0.0.0'\n"
 "config device 'nf_landev'\n option name 'br-lan'\n option type 'bridge'\n list ports 'lan3'\n list ports 'lan4'\n"
 "config device 'nf_subdev'\n option name 'br-subscriber'\n option type 'bridge'\n list ports 'lan1'\n list ports 'lan2'\n"
 "config interface 'lan'\n option device 'br-lan'\n option proto 'static'\n option ipaddr '192.168.1.1'\n option netmask '255.255.255.0'\n"
 "config interface 'subscriber'\n option device 'br-subscriber'\n option proto 'static'\n option ipaddr '10.77.30.1'\n option netmask '255.255.255.0'\n";
static const char guest[]=
 "config device 'nf_guestdev'\n option name 'br-guest'\n option type 'bridge'\n"
 "config interface 'guest'\n option device 'br-guest'\n option proto 'static'\n option ipaddr '10.77.31.1'\n option netmask '255.255.255.0'\n";
static const char *uplink[]={
 "config interface 'wan'\n option device 'wan'\n option proto 'dhcp'\n",
 "config interface 'wan'\n option device 'wan'\n option proto 'pppoe'\n option username 'synthetic user'\n option password 'fixture pass'\n",
 "config interface 'wwan'\n option proto 'dhcp'\n"};
static const char *names[]={"network","wireless","firewall","dhcp","opennds"};
static const char id[]="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static const char owner[]="fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
static void put(int d,const char *n,const char *v){
 int f=openat(d,n,O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW,0600);
 assert(f>=0&&write(f,v,strlen(v))==(ssize_t)strlen(v)&&!close(f));
}
static int noop(void *p){(void)p;return 1;}
typedef struct {int j,l,mode,guest,drift,calls;} fixture;
static int visit(void *opaque,const char *data,size_t n){
 fixture *f=opaque;nf_snapshot_profile p;
 f->calls++;assert(nf_snapshot_profile_parse(data,n,&p)&&p.mode==(nf_uplink)f->mode&&p.guest==f->guest);
 if(f->drift==1){put(f->l,"wireless","changed");put(f->l,"wireless","prior");}
 if(f->drift==2){assert(!unlinkat(f->j,"next.firewall",0));put(f->j,"next.firewall","next");}
 if(f->drift==3){assert(!unlinkat(f->j,"live.pending",0));char marker[180];snprintf(marker,sizeof marker,"20 %s %s\n",id,owner);put(f->j,"live.pending",marker);}
 return 1;
}
static int visit_pair(void *opaque,const char *data,size_t n,const char *wireless,size_t w){
 assert(w==5&&!memcmp(wireless,"prior",5));
 return visit(opaque,data,n);
}
int main(void){
 char data[4096],bad[4096];nf_snapshot_profile p;
 for(int m=0;m<3;m++)for(int g=0;g<2;g++){
  snprintf(data,sizeof data,"%s%s%s",base,g?guest:"",uplink[m]);
  assert(nf_snapshot_profile_parse(data,strlen(data),&p)&&p.mode==(nf_uplink)m&&p.guest==g);
 }
 snprintf(data,sizeof data,"%s%s",base,uplink[0]);
 const char *extra[]={" option proto 'dhcp'\n"," option ip6assign '64'\n","config interface 'wan6'\n","config interface 'wwan'\n option proto 'dhcp'\n"," option device 'wan';\n"," option password 'a' 'b'\n"," option password 'a\\b'\n"};
 for(unsigned i=0;i<sizeof extra/sizeof extra[0];i++){
  snprintf(bad,sizeof bad,"%s%s",data,extra[i]);
  assert(!nf_snapshot_profile_parse(bad,strlen(bad),&p));
 }
 assert(!nf_snapshot_profile_parse(data,strlen(data)-1,&p));
 strcpy(bad,data);char *port=strstr(bad,"lan3");assert(port);port[3]='1';
 assert(!nf_snapshot_profile_parse(bad,strlen(bad),&p));
 umask(077);
 char j[]="/tmp/nf-prof-j-XXXXXX",l[]="/tmp/nf-prof-l-XXXXXX",c[]="/tmp/nf-prof-c-XXXXXX";
 assert(mkdtemp(j)&&mkdtemp(l)&&mkdtemp(c));
 int jd=open(j,O_RDONLY|O_DIRECTORY),ld=open(l,O_RDONLY|O_DIRECTORY),cd=open(c,O_RDONLY|O_DIRECTORY);
 assert(jd>=0&&ld>=0&&cd>=0&&!flock(jd,LOCK_EX|LOCK_NB));
 for(unsigned i=0;i<5;i++){put(ld,names[i],i==0?data:"prior");put(cd,names[i],i==0?data:i==2?"next":"prior");}
 fixture f={.j=jd,.l=ld,.mode=0,.guest=0};
 assert(!nf_live_owned_pending_visit(jd,ld,1,visit,&f)&&f.calls==0);
 assert(nf_live_begin_owned(jd,ld,cd,20,id,owner,noop,NULL));
 assert(!nf_live_owned_pending_visit(jd,ld,0,visit,&f)&&f.calls==0);
 assert(nf_live_owned_pending_visit(jd,ld,1,visit,&f)&&f.calls==1);
 for(int i=1;i<=3;i++){f.drift=i;assert(!nf_live_owned_pending_visit_pair(jd,ld,1,visit_pair,&f));}
 f.drift=0;
 assert(nf_live_owned_pending_visit_pair(jd,ld,1,visit_pair,&f));
 put(ld,"firewall","prior");assert(nf_live_owned_pending_visit_pair(jd,ld,0,visit_pair,&f));
 assert(nf_live_recover(jd,ld,noop,NULL)&&nf_live_receipt_ack(jd,id,2));
 for(unsigned i=0;i<5;i++){
  char n[32];snprintf(n,sizeof n,"prior.%s",names[i]);assert(!unlinkat(jd,n,0));
  snprintf(n,sizeof n,"next.%s",names[i]);assert(!unlinkat(jd,n,0));
  assert(!unlinkat(ld,names[i],0)&&!unlinkat(cd,names[i],0));
 }
 close(jd);close(ld);close(cd);assert(!rmdir(j)&&!rmdir(l)&&!rmdir(c));
 puts("PASS: six strict snapshot profiles, unsupported and ambiguous UCI rejection; same-byte active, durable snapshot and marker replacement rejected");
 return 0;
}
