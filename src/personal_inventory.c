/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _DEFAULT_SOURCE
#include "personal_inventory.h"
#include "listener_policy.h"
#include <arpa/inet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int64_t mono_ms(void){
 struct timespec t;
 if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
 return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static unsigned personal_index(void){
 unsigned index=if_nametoindex("br-lan");
 if(!index)return 0;
 int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
 if(fd<0)return 0;
 struct ifreq q={0};memcpy(q.ifr_name,"br-lan",7);
 int ok=!ioctl(fd,SIOCGIFFLAGS,&q)&&(q.ifr_flags&IFF_UP)&&!(q.ifr_flags&(IFF_LOOPBACK|IFF_POINTOPOINT));
 close(fd);return ok?index:0;
}
static int observe(const struct nlmsghdr *h,unsigned index,uint32_t gateway,nf_personal_device slots[256]){
 if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ndmsg)))return 0;
 const struct ndmsg *d=NLMSG_DATA(h);
 if(d->ndm_family!=AF_INET||d->ndm_ifindex!=(int)index)return 1;
 if(d->ndm_state!=NUD_REACHABLE||(d->ndm_flags&NTF_PROXY))return 1;
 int left=(int)NLMSG_PAYLOAD(h,sizeof *d),dst=0,ll=0;
 struct in_addr ip={0};unsigned char mac[6]={0};
 for(struct rtattr *a=(struct rtattr*)((char*)d+NLMSG_ALIGN(sizeof *d));RTA_OK(a,left);a=RTA_NEXT(a,left)){
  if(a->rta_type==NDA_DST){if(dst++||RTA_PAYLOAD(a)!=sizeof ip)return 0;memcpy(&ip,RTA_DATA(a),sizeof ip);}
  if(a->rta_type==NDA_LLADDR){if(ll++||RTA_PAYLOAD(a)!=sizeof mac)return 0;memcpy(mac,RTA_DATA(a),sizeof mac);}
 }
 if(left||!dst||!ll)return 0;
 uint32_t addr=ntohl(ip.s_addr);unsigned host=addr&255;
 if((addr&UINT32_C(0xffffff00))!=(gateway&UINT32_C(0xffffff00))||addr==gateway||!host||host==255)return 1;
 if((mac[0]&1)||!(mac[0]|mac[1]|mac[2]|mac[3]|mac[4]|mac[5]))return 0;
 nf_personal_device row={0};
 if(!inet_ntop(AF_INET,&ip,row.ip,sizeof row.ip))return 0;
 if(snprintf(row.mac,sizeof row.mac,"%02x:%02x:%02x:%02x:%02x:%02x",(unsigned)mac[0],(unsigned)mac[1],(unsigned)mac[2],(unsigned)mac[3],(unsigned)mac[4],(unsigned)mac[5])!=17)return 0;
 if(slots[host].ip[0]&&strcmp(slots[host].mac,row.mac))return 0;
 slots[host]=row;return 1;
}
int nf_personal_inventory(nf_personal_device *out,size_t cap,size_t *count){
 if(!out||!count)return 0;
 unsigned index=personal_index();struct in_addr gateway;
 if(!index||inet_pton(AF_INET,NF_ADMIN_ADDR,&gateway)!=1)return 0;
 int64_t start=mono_ms();if(start<0)return 0;
 int fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_ROUTE);
 if(fd<0)return 0;
 nf_personal_device slots[256]={0};
 struct {struct nlmsghdr h;struct ndmsg d;} req={0};
 struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
 req.h.nlmsg_len=NLMSG_LENGTH(sizeof req.d);req.h.nlmsg_type=RTM_GETNEIGH;
 req.h.nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP;req.h.nlmsg_seq=1;req.d.ndm_family=AF_INET;req.d.ndm_ifindex=(int)index;
 int ok=0;
 if(sendto(fd,&req,req.h.nlmsg_len,0,(struct sockaddr*)&kernel,sizeof kernel)!=(ssize_t)req.h.nlmsg_len)goto done;
 for(unsigned batch=0;batch<128;batch++){
  int64_t now=mono_ms();if(now<start||now-start>=1500)goto done;
  struct pollfd p={.fd=fd,.events=POLLIN};
  if(poll(&p,1,(int)(1500-(now-start)))!=1||p.revents!=POLLIN)goto done;
  union {struct nlmsghdr align;char bytes[16384];} buf;
  struct sockaddr_nl sender={0};struct iovec iov={buf.bytes,sizeof buf.bytes};
  struct msghdr msg={.msg_name=&sender,.msg_namelen=sizeof sender,.msg_iov=&iov,.msg_iovlen=1};
  ssize_t len=recvmsg(fd,&msg,0);
  if(len<=0||(msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC))||msg.msg_namelen!=sizeof sender||sender.nl_family!=AF_NETLINK||sender.nl_pid)goto done;
  int left=(int)len;
  for(struct nlmsghdr *h=(struct nlmsghdr*)buf.bytes;NLMSG_OK(h,left);h=NLMSG_NEXT(h,left)){
   if(h->nlmsg_seq!=1||(h->nlmsg_flags&NLM_F_DUMP_INTR))goto done;
   if(h->nlmsg_type==NLMSG_DONE){
    int err=0;size_t payload=NLMSG_PAYLOAD(h,0);
    if(payload&&payload<sizeof err)goto done;
    if(payload)memcpy(&err,NLMSG_DATA(h),sizeof err);
    if(err||left!=(int)NLMSG_ALIGN(h->nlmsg_len)||personal_index()!=index)goto done;
    int64_t finish=mono_ms();if(finish<start||finish-start>=1500)goto done;
    size_t n=0;for(unsigned i=1;i<255;i++)if(slots[i].ip[0])n++;
    if(n>cap||n>NF_PERSONAL_MAX)goto done;
    n=0;for(unsigned i=1;i<255;i++)if(slots[i].ip[0])out[n++]=slots[i];
    *count=n;ok=1;goto done;
   }
   if(h->nlmsg_type!=RTM_NEWNEIGH||!observe(h,index,ntohl(gateway.s_addr),slots))goto done;
  }
  if(left)goto done;
 }
 done:close(fd);return ok;
}
