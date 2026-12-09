/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _DEFAULT_SOURCE
#include "uplink_observation.h"
#include <arpa/inet.h>
#include <errno.h>
#include <linux/netlink.h>
#include <linux/fib_rules.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define NF_LINK_EXPECTED_MAX 15
struct expected_link {
 const char *name;
 unsigned index,master,bridge,seen;
};
struct bridge_layout {
 struct expected_link links[NF_LINK_EXPECTED_MAX];
 unsigned count,guest;
};
struct snapshot {
 unsigned index, prefix, addresses, defaults, rules;
 struct in_addr local, gateway, peer;
 unsigned point;
 struct bridge_layout *layout;
};
static int64_t millis(void){
 struct timespec t;
 if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
 return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int copy_attr(const struct rtattr *a,void *out,size_t size){
 if(RTA_PAYLOAD(a)!=size)return 0;
 memcpy(out,RTA_DATA(a),size);return 1;
}
static int address(const struct nlmsghdr *h,struct snapshot *s){
 if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ifaddrmsg)))return 0;
 const struct ifaddrmsg *m=NLMSG_DATA(h);
 if(m->ifa_family!=AF_INET||m->ifa_index!=s->index)return 1;
 if(++s->addresses!=1||m->ifa_scope!=RT_SCOPE_UNIVERSE||m->ifa_prefixlen<1||m->ifa_prefixlen>32)return 0;
 unsigned flags=m->ifa_flags;int local=0,peer=0,have_flags=0,have_cache=0;
 struct in_addr other={0};struct ifa_cacheinfo cache={0};
 int n=IFA_PAYLOAD(h);
 for(struct rtattr *a=IFA_RTA(m);RTA_OK(a,n);a=RTA_NEXT(a,n)){
  switch(a->rta_type){
   case IFA_LOCAL:if(local++||!copy_attr(a,&s->local,sizeof s->local))return 0;break;
   case IFA_ADDRESS:if(peer++||!copy_attr(a,&other,sizeof other))return 0;break;
   case IFA_FLAGS:if(have_flags++||!copy_attr(a,&flags,sizeof flags))return 0;break;
   case IFA_CACHEINFO:if(have_cache++||!copy_attr(a,&cache,sizeof cache))return 0;break;
   default:break;
  }
 }
 if(n||!local||!peer||(s->point?(other.s_addr==s->local.s_addr||m->ifa_prefixlen!=32):other.s_addr!=s->local.s_addr)||
    (flags&(IFA_F_TENTATIVE|IFA_F_DADFAILED|IFA_F_DEPRECATED))||
    (have_cache&&(!cache.ifa_valid||!cache.ifa_prefered)))return 0;
 s->peer=other;s->prefix=m->ifa_prefixlen;return 1;
}
static int route(const struct nlmsghdr *h,struct snapshot *s){
 if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct rtmsg)))return 0;
 const struct rtmsg *m=NLMSG_DATA(h);
 if(m->rtm_family!=AF_INET||m->rtm_dst_len!=0)return 1;
 unsigned table=m->rtm_table,index=0;
 struct in_addr gw={0};
 int n=RTM_PAYLOAD(h),have_table=0,have_index=0,have_gw=0,unsupported=0;
 for(struct rtattr *a=RTM_RTA(m);RTA_OK(a,n);a=RTA_NEXT(a,n)){
  switch(a->rta_type){
   case RTA_TABLE:if(have_table++||!copy_attr(a,&table,sizeof table))return 0;break;
   case RTA_OIF:if(have_index++||!copy_attr(a,&index,sizeof index))return 0;break;
   case RTA_GATEWAY:if(have_gw++||!copy_attr(a,&gw,sizeof gw))return 0;break;
   case RTA_MULTIPATH:case RTA_NH_ID:case RTA_VIA:unsupported=1;break;
   default:break;
  }
 }
 if(n)return 0;
 if(table!=RT_TABLE_MAIN)return 1;
 if(++s->defaults!=1||m->rtm_type!=RTN_UNICAST||m->rtm_src_len||
    (m->rtm_flags&(RTNH_F_DEAD|RTNH_F_LINKDOWN))||unsupported||
    !have_index||index!=s->index||!have_gw)return 0;
 if(s->point&&gw.s_addr!=s->peer.s_addr)return 0;
 s->gateway=gw;return 1;
}
/* Only the three canonical IPv4 policy rules are supported. Reject selectors,
 * alternate tables, suppression, goto and noncanonical priorities rather than
 * reporting CLEAR from a main-table route that traffic may never use. */
static int rule(const struct nlmsghdr *h,struct snapshot *s){
 if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct fib_rule_hdr)))return 0;
 const struct fib_rule_hdr *m=NLMSG_DATA(h);
 if(m->family!=AF_INET||m->dst_len||m->src_len||m->tos||m->res1||m->res2||
    m->flags||m->action!=FR_ACT_TO_TBL)return 0;
 unsigned table=m->table,priority=0,seen=0;
 int n=NLMSG_PAYLOAD(h,sizeof *m);
 for(struct rtattr *a=(struct rtattr *)((char *)m+NLMSG_ALIGN(sizeof *m));RTA_OK(a,n);a=RTA_NEXT(a,n)){
  unsigned bit=0,v=0;unsigned char protocol=0;
  switch(a->rta_type){
   case FRA_TABLE:bit=1;if(!copy_attr(a,&v,sizeof v)||v!=table)return 0;break;
   case FRA_PRIORITY:bit=2;if(!copy_attr(a,&priority,sizeof priority))return 0;break;
   case FRA_PROTOCOL:
    bit=4;
    if(!copy_attr(a,&protocol,sizeof protocol)||
       (protocol!=RTPROT_KERNEL&&protocol!=RTPROT_BOOT&&protocol!=RTPROT_UNSPEC))return 0;
    break;
   case FRA_SUPPRESS_PREFIXLEN:bit=8;if(!copy_attr(a,&v,sizeof v)||v!=UINT32_MAX)return 0;break;
   case FRA_SUPPRESS_IFGROUP:bit=16;if(!copy_attr(a,&v,sizeof v)||v!=UINT32_MAX)return 0;break;
   default:return 0;
  }
  if(seen&bit)return 0;
  seen|=bit;
 }
 if(n)return 0;
 unsigned bit=table==RT_TABLE_LOCAL&&priority==0?1:
              table==RT_TABLE_MAIN&&priority==32766?2:
              table==RT_TABLE_DEFAULT&&priority==32767?4:0;
 if(!bit||(s->rules&bit))return 0;
 s->rules|=bit;return 1;
}
static int attr_string(const struct rtattr *a,const char **out,size_t max){
 size_t n=RTA_PAYLOAD(a);
 const char *p=RTA_DATA(a);
 if(n<2||n>max||p[n-1]||memchr(p,0,n-1))return 0;
 *out=p;return 1;
}
static int link_record(const struct nlmsghdr *h,struct bridge_layout *l){
 if(!l||h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ifinfomsg)))return 0;
 const struct ifinfomsg *m=NLMSG_DATA(h);
 if(m->ifi_index<=0)return 0;
 const char *name=NULL,*kind=NULL;
 unsigned master=0,have_master=0,have_info=0;
 int n=IFLA_PAYLOAD(h);
 for(struct rtattr *a=IFLA_RTA(m);RTA_OK(a,n);a=RTA_NEXT(a,n)){
  switch(a->rta_type&NLA_TYPE_MASK){
   case IFLA_IFNAME:
    if(name||!attr_string(a,&name,IFNAMSIZ))return 0;
    break;
   case IFLA_MASTER:
    if(have_master++||!copy_attr(a,&master,sizeof master)||!master)return 0;
    break;
   case IFLA_LINKINFO:{
    if(have_info++)return 0;
    int left=RTA_PAYLOAD(a);
    for(struct rtattr *b=RTA_DATA(a);RTA_OK(b,left);b=RTA_NEXT(b,left))
     if((b->rta_type&NLA_TYPE_MASK)==IFLA_INFO_KIND)
      if(kind||!attr_string(b,&kind,64))return 0;
    if(left)return 0;
    break;
   }
   default:break;
  }
 }
 if(n||!name||(!l->guest&&!strcmp(name,"br-guest")))return 0;
 unsigned index=(unsigned)m->ifi_index;
 for(unsigned i=0;i<l->count;i++){
  struct expected_link *e=&l->links[i];
  if(index==e->index||!strcmp(name,e->name)){
   if(e->seen++||index!=e->index||strcmp(name,e->name)||master!=e->master||
      (unsigned)(kind&&!strcmp(kind,"bridge"))!=e->bridge)return 0;
   return 1;
  }
 }
 /* Every actual member of each managed bridge must be in the inventory. */
 for(unsigned i=0;i<l->count;i++)
  if(l->links[i].bridge&&master==l->links[i].index)return 0;
 return 1;
}
static int dump(unsigned type,struct snapshot *s,int64_t end){
 int fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_ROUTE);
 if(fd<0)return 0;
 int ok=0;
 struct {struct nlmsghdr h;union {struct ifaddrmsg a;struct rtmsg r;struct fib_rule_hdr f;struct ifinfomsg l;} body;} req={0};
 struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
 req.h.nlmsg_type=(unsigned short)type;req.h.nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP;req.h.nlmsg_seq=1;
 if(type==RTM_GETADDR){req.h.nlmsg_len=NLMSG_LENGTH(sizeof req.body.a);req.body.a.ifa_family=AF_INET;}
 else if(type==RTM_GETRULE){req.h.nlmsg_len=NLMSG_LENGTH(sizeof req.body.f);req.body.f.family=AF_INET;}
 else if(type==RTM_GETLINK){req.h.nlmsg_len=NLMSG_LENGTH(sizeof req.body.l);req.body.l.ifi_family=AF_UNSPEC;}
 else{req.h.nlmsg_len=NLMSG_LENGTH(sizeof req.body.r);req.body.r.rtm_family=AF_INET;}
 if(sendto(fd,&req,req.h.nlmsg_len,0,(struct sockaddr*)&kernel,sizeof kernel)!=(ssize_t)req.h.nlmsg_len)goto done;
 for(unsigned batch=0;batch<128;batch++){
  int64_t now=millis();if(now<0||now>=end)goto done;
  struct pollfd p={.fd=fd,.events=POLLIN};
  if(poll(&p,1,(int)(end-now))!=1||p.revents!=POLLIN)goto done;
  union {struct nlmsghdr align;char bytes[16384];} buf;
  struct sockaddr_nl sender={0};struct iovec iov={buf.bytes,sizeof buf.bytes};
  struct msghdr msg={.msg_name=&sender,.msg_namelen=sizeof sender,.msg_iov=&iov,.msg_iovlen=1};
  ssize_t size=recvmsg(fd,&msg,0);
  if(size<=0||(msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC))||msg.msg_namelen!=sizeof sender||sender.nl_family!=AF_NETLINK||sender.nl_pid)goto done;
  int left=(int)size;
  for(struct nlmsghdr *h=(struct nlmsghdr*)buf.bytes;NLMSG_OK(h,left);h=NLMSG_NEXT(h,left)){
   if(h->nlmsg_seq!=1||(h->nlmsg_flags&NLM_F_DUMP_INTR))goto done;
   if(h->nlmsg_type==NLMSG_DONE){
    int err=0;size_t len=NLMSG_PAYLOAD(h,0);
    if(len&&len<sizeof err)goto done;
    if(len)memcpy(&err,NLMSG_DATA(h),sizeof err);
    if(err||left!=(int)NLMSG_ALIGN(h->nlmsg_len))goto done;
    ok=1;goto done;
   }
   if(type==RTM_GETADDR){if(h->nlmsg_type!=RTM_NEWADDR||!address(h,s))goto done;}
   else if(type==RTM_GETRULE){if(h->nlmsg_type!=RTM_NEWRULE||!rule(h,s))goto done;}
   else if(type==RTM_GETLINK){if(h->nlmsg_type!=RTM_NEWLINK||!link_record(h,s->layout))goto done;}
   else if(h->nlmsg_type!=RTM_NEWROUTE||!route(h,s))goto done;
  }
  if(left)goto done;
 }
 done:close(fd);return ok;
}
static unsigned mode_index(const char *name,unsigned point){
 unsigned index=if_nametoindex(name);
 if(!index)return 0;
 int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
 if(fd<0)return 0;
 struct ifreq req={0};memcpy(req.ifr_name,name,strlen(name)+1);
 int ok=!ioctl(fd,SIOCGIFFLAGS,&req)&&(req.ifr_flags&IFF_UP)&&!(req.ifr_flags&IFF_LOOPBACK)&&!!(req.ifr_flags&IFF_POINTOPOINT)==point;
 close(fd);return ok?index:0;
}
static unsigned up_index(const char *name){return mode_index(name,0);}
static int collect(const char *name,struct snapshot *s,int64_t end){
 s->index=mode_index(name,s->point);
 return s->index&&dump(RTM_GETADDR,s,end)&&dump(RTM_GETROUTE,s,end)&&dump(RTM_GETRULE,s,end)&&
        s->addresses==1&&s->defaults==1&&s->rules==7&&mode_index(name,s->point)==s->index;
}
nf_uplink_ipv4_result nf_observe_uplink_ipv4(const char *name,int guest){
 if(!name||!name[0]||strnlen(name,IFNAMSIZ)>=IFNAMSIZ||(guest!=0&&guest!=1))return NF_UPLINK_IPV4_INVALID;
 int64_t start=millis();if(start<0)return NF_UPLINK_IPV4_INVALID;
 struct snapshot a={0},b={0};
 if(!collect(name,&a,start+1500)||!collect(name,&b,start+1500)||
    a.index!=b.index||a.prefix!=b.prefix||a.local.s_addr!=b.local.s_addr||a.gateway.s_addr!=b.gateway.s_addr)return NF_UPLINK_IPV4_INVALID;
 int64_t finish=millis();
 if(finish<start||finish>=start+1500)return NF_UPLINK_IPV4_INVALID;
 char local[INET_ADDRSTRLEN],gateway[INET_ADDRSTRLEN];
 if(!inet_ntop(AF_INET,&b.local,local,sizeof local)||!inet_ntop(AF_INET,&b.gateway,gateway,sizeof gateway))return NF_UPLINK_IPV4_INVALID;
 return nf_config_check_uplink_ipv4(local,(int)b.prefix,gateway,guest);
}

/* Fixed fresh-install address topology; not proof of bridge membership,
 * actual DHCP lease origin, netifd state or management reachability. */
static int local_ready(const char *name,const char *expected,struct snapshot *s,int64_t end){
 struct in_addr want;
 s->index=up_index(name);
 return s->index&&inet_pton(AF_INET,expected,&want)==1&&
        dump(RTM_GETADDR,s,end)&&s->addresses==1&&s->prefix==24&&
        s->local.s_addr==want.s_addr&&up_index(name)==s->index;
}
static int guest_absent(void){
 errno=0;
 return !if_nametoindex("br-guest")&&(errno==ENODEV||errno==ENXIO);
}
static int collect_uplink(const char *device,unsigned point,int guest,struct snapshot s[4],int64_t end){
 char local[INET_ADDRSTRLEN],gateway[INET_ADDRSTRLEN];
 s[0].point=point;
 if(!collect(device,&s[0],end)||
    !inet_ntop(AF_INET,&s[0].local,local,sizeof local)||
    !inet_ntop(AF_INET,&s[0].gateway,gateway,sizeof gateway)||
    nf_config_check_uplink_ipv4(local,(int)s[0].prefix,gateway,guest)!=NF_UPLINK_IPV4_CLEAR||
    !local_ready("br-lan","192.168.1.1",&s[1],end)||
    !local_ready("br-subscriber","10.77.30.1",&s[2],end))return 0;
 if(guest){
  if(!local_ready("br-guest","10.77.31.1",&s[3],end))return 0;
 }else if(!guest_absent())return 0;
 for(unsigned i=0;i<3u+(unsigned)guest;i++)
  for(unsigned j=0;j<i;j++)if(s[i].index==s[j].index)return 0;
 return 1;
}
static int topology_match(const char *device,unsigned point,int guest,const char *local,unsigned prefix,const char *gateway,int64_t end_ms){
 if(guest!=0&&guest!=1)return 0;
 int64_t start=millis();if(start<0||end_ms<=start)return 0;
 if(end_ms-start>1500)end_ms=start+1500;
 struct snapshot a[4]={{0}},b[4]={{0}};
 if(!collect_uplink(device,point,guest,a,end_ms)||!collect_uplink(device,point,guest,b,end_ms))return 0;
 for(unsigned i=0;i<3u+(unsigned)guest;i++)
  if(a[i].index!=b[i].index||a[i].prefix!=b[i].prefix||
     a[i].local.s_addr!=b[i].local.s_addr||a[i].gateway.s_addr!=b[i].gateway.s_addr||a[i].peer.s_addr!=b[i].peer.s_addr)return 0;
 if(local){
  struct in_addr l,g;
  if(!gateway||inet_pton(AF_INET,local,&l)!=1||inet_pton(AF_INET,gateway,&g)!=1||
     b[0].local.s_addr!=l.s_addr||b[0].gateway.s_addr!=g.s_addr||b[0].prefix!=prefix)return 0;
 }
 int64_t finish=millis();
 return finish>=start&&finish<end_ms;
}
int nf_observe_wired_dhcp_topology(int guest,int64_t end_ms){
 return topology_match("wan",0,guest,NULL,0,NULL,end_ms);
}
int nf_observe_wired_dhcp_match(int guest,const char *local,unsigned prefix,const char *gateway,int64_t end_ms){
 if(!local||!gateway||prefix<1||prefix>32)return 0;
 return topology_match("wan",0,guest,local,prefix,gateway,end_ms);
}

static int add_expected(struct bridge_layout *l,const char *name,unsigned master,unsigned bridge){
 if(!name||!name[0]||strnlen(name,IFNAMSIZ)>=IFNAMSIZ||l->count>=NF_LINK_EXPECTED_MAX)return 0;
 unsigned index=if_nametoindex(name);
 if(!index)return 0;
 for(unsigned i=0;i<l->count;i++)
  if(index==l->links[i].index||!strcmp(name,l->links[i].name))return 0;
 l->links[l->count++]=(struct expected_link){name,index,master,bridge,0};
 return 1;
}
static int collect_layout(struct bridge_layout *l,const char *uplink,int guest,const nf_bridge_member *extra,unsigned count,int64_t end){
 l->guest=(unsigned)guest;
 if(!add_expected(l,"br-lan",0,1)||!add_expected(l,"br-subscriber",0,1)||
    (guest&&!add_expected(l,"br-guest",0,1))||!add_expected(l,"wan",0,0)||
    !add_expected(l,"lan1",l->links[1].index,0)||!add_expected(l,"lan2",l->links[1].index,0)||
    !add_expected(l,"lan3",l->links[0].index,0)||!add_expected(l,"lan4",l->links[0].index,0))return 0;
 if(strcmp(uplink,"wan")&&!add_expected(l,uplink,0,0))return 0;
 for(unsigned i=0;i<count;i++){
  unsigned zone=(unsigned)extra[i].zone;
  if(zone<1||zone>2u+(unsigned)guest||
     !add_expected(l,extra[i].name,l->links[zone-1].index,0))return 0;
 }
 struct snapshot s={.layout=l};
 if(!dump(RTM_GETLINK,&s,end))return 0;
 for(unsigned i=0;i<l->count;i++)
  if(l->links[i].seen!=1||if_nametoindex(l->links[i].name)!=l->links[i].index)return 0;
 return 1;
}
int nf_observe_mode_bridge_membership(nf_uplink mode,const char *device,int guest,const nf_bridge_member *extra,unsigned count,int64_t end_ms){
 if(!device||!device[0]||strnlen(device,IFNAMSIZ)>=IFNAMSIZ)return 0;
 if(mode==NF_WIRED_DHCP){if(strcmp(device,"wan"))return 0;}
 else if(mode==NF_WIRED_PPPOE){if(strcmp(device,"pppoe-wan"))return 0;}
 else if(mode!=NF_WISP_DHCP||!strcmp(device,"wan")||!strcmp(device,"lo")||
         !strcmp(device,"pppoe-wan")||!strncmp(device,"br-",3)||
         !strcmp(device,"lan1")||!strcmp(device,"lan2")||!strcmp(device,"lan3")||!strcmp(device,"lan4"))return 0;
 if((guest!=0&&guest!=1)||count>6||(count&&!extra))return 0;
 int64_t start=millis();if(start<0||end_ms<=start)return 0;
 if(end_ms-start>1500)end_ms=start+1500;
 struct bridge_layout a={0},b={0};
 if(!collect_layout(&a,device,guest,extra,count,end_ms)||!collect_layout(&b,device,guest,extra,count,end_ms)||a.count!=b.count)return 0;
 for(unsigned i=0;i<a.count;i++)
  if(a.links[i].index!=b.links[i].index||a.links[i].master!=b.links[i].master)return 0;
 int64_t finish=millis();
 return finish>=start&&finish<end_ms;
}

int nf_observe_bridge_membership(int guest,const nf_bridge_member *extra,unsigned count,int64_t end_ms){
 return nf_observe_mode_bridge_membership(NF_WIRED_DHCP,"wan",guest,extra,count,end_ms);
}
/* Trusted station name only; not a request value or wireless provenance. */
int nf_observe_mode_uplink_match(nf_uplink mode,const char *device,int guest,const char *local,unsigned prefix,const char *gateway,int64_t end){
 if(!device||!device[0]||strnlen(device,IFNAMSIZ)>=IFNAMSIZ||!local||!gateway||prefix<1||prefix>32)return 0;
 if(mode==NF_WIRED_DHCP)return !strcmp(device,"wan")&&nf_observe_wired_dhcp_match(guest,local,prefix,gateway,end);
 if(mode==NF_WIRED_PPPOE)return !strcmp(device,"pppoe-wan")&&prefix==32&&topology_match(device,1,guest,local,prefix,gateway,end);
 if(mode!=NF_WISP_DHCP||!strcmp(device,"wan")||!strcmp(device,"lo")||
    !strcmp(device,"pppoe-wan")||!strncmp(device,"br-",3)||
    !strcmp(device,"lan1")||!strcmp(device,"lan2")||!strcmp(device,"lan3")||!strcmp(device,"lan4"))return 0;
 return topology_match(device,0,guest,local,prefix,gateway,end);
}
