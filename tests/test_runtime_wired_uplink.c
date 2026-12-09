/* SPDX-License-Identifier: GPL-3.0-or-later */
#define NF_RUNTIME_FW4_READBACK 1
#define NF_RUNTIME_WIRED_UPLINK 1
#define main nf_runtime_original_main
#include "../src/runtime.c"
#undef main
#include <assert.h>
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

static void write_profile(int d,int mode,int g){
 char buf[4096];int n=snprintf(buf,sizeof buf,"%s%s%s",base,g?guest:"",uplink[mode]);
 assert(n>0&&(size_t)n<sizeof buf);
 int f=openat(d,"network",O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW,0600);
 assert(f>=0&&write(f,buf,(size_t)n)==n&&!close(f));
}
static void wiped(const char *p){for(size_t i=0;i<65537;i++)assert(!p[i]);}
int main(void){
 umask(077);char tmp[]="/tmp/nf-wired-XXXXXX";assert(mkdtemp(tmp));
 int d=open(tmp,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);assert(d>=0);
 service *c=calloc(1,sizeof *c);assert(c);
 c->json=malloc(CAP+1);assert(c->json);
 nf_runtime_uplink a,b;
 for(int m=0;m<2;m++)for(int g=0;g<2;g++){
  write_profile(d,m,g);
  assert(nf_runtime_uplink_read(d,&a,c->json));wiped(c->json);
  assert(a.profile.mode==(nf_uplink)m&&a.profile.guest==g);
  assert(nf_runtime_uplink_read(d,&b,c->json)&&nf_runtime_uplink_same(&a,&b));
  c->managed=1;c->uplink=a;
  assert(!strcmp(runtime_wan(c),m?"pppoe-wan":"wan"));
  assert(layout(c)&&runtime_guards_ok(c->json,runtime_wan(c)));
  assert(!runtime_guards_ok(c->json,m?"wan":"pppoe-wan"));
  assert(!unlinkat(d,"network",0));write_profile(d,m,g);
  assert(nf_runtime_uplink_read(d,&b,c->json)&&!nf_runtime_uplink_same(&a,&b));
 }
 for(int g=0;g<2;g++){write_profile(d,2,g);assert(!nf_runtime_uplink_read(d,&a,c->json));wiped(c->json);}
 write_profile(d,0,0);
 assert(!fchmodat(d,"network",0644,0));
 assert(!nf_runtime_uplink_read(d,&a,c->json));wiped(c->json);
 assert(!unlinkat(d,"network",0)&&!symlinkat("missing",d,"network"));
 assert(!nf_runtime_uplink_read(d,&a,c->json));
 assert(!unlinkat(d,"network",0));
 int64_t now=mono(NULL);assert(now>=0&&!nf_pppoe_link_sample(now+1500));
 close(d);assert(!rmdir(tmp));free(c->json);free(c);
 puts("PASS: four committed wired profiles, actual matching WAN guard layout, wrong WAN/drift/unsafe files/WISP/fake PPP rejected");
 return 0;
}
