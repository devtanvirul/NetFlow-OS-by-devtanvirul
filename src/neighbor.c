#define _DEFAULT_SOURCE
#include "network.h"
#include <arpa/inet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

/* Only a kernel-originated, reachable neighbor on the subscriber bridge is accepted.
   No ARP probes, no command execution, no proxy/forwarded headers. */
int nf_kernel_resolve(const char *peer,char mac[18],void *ctx){
 (void)ctx;if(!peer||!mac)return -1;
 union {struct in6_addr v6;unsigned char bytes[16];} address;unsigned char *ip=address.bytes;int family=AF_INET,len=4;
 if(inet_pton(family,peer,ip)!=1){family=AF_INET6;len=16;if(inet_pton(family,peer,ip)!=1)return 0;}
 if((family==AF_INET&&(ip[0]==0||ip[0]==127||ip[0]>=224))||(family==AF_INET6&&(IN6_IS_ADDR_UNSPECIFIED(&address.v6)||IN6_IS_ADDR_LOOPBACK(&address.v6)||IN6_IS_ADDR_MULTICAST(&address.v6)||IN6_IS_ADDR_V4MAPPED(&address.v6))))return 0;
 unsigned int index=if_nametoindex("br-subscriber");if(!index)return 0;
 int fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE);if(fd<0)return -1;
 struct timeval timeout={.tv_sec=1,.tv_usec=0};int result=-1,found=0;char chosen[18];
 struct {struct nlmsghdr h;struct ndmsg d;} req={0};struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
 if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof timeout))goto done;
 req.h.nlmsg_len=NLMSG_LENGTH(sizeof req.d);req.h.nlmsg_type=RTM_GETNEIGH;req.h.nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP;req.h.nlmsg_seq=1;req.d.ndm_family=(unsigned char)family;req.d.ndm_ifindex=(int)index;
 if(sendto(fd,&req,req.h.nlmsg_len,0,(struct sockaddr*)&kernel,sizeof kernel)!=(ssize_t)req.h.nlmsg_len)goto done;
 for(int batch=0;batch<256;batch++){
  union {struct nlmsghdr align;char bytes[16384];} buf;struct sockaddr_nl sender={0};struct iovec iov={buf.bytes,sizeof buf.bytes};struct msghdr msg={.msg_name=&sender,.msg_namelen=sizeof sender,.msg_iov=&iov,.msg_iovlen=1};
  ssize_t n=recvmsg(fd,&msg,0);if(n<=0||(msg.msg_flags&MSG_TRUNC)||sender.nl_pid!=0)goto done;
  int remain=(int)n;for(struct nlmsghdr *h=(struct nlmsghdr*)buf.bytes;NLMSG_OK(h,remain);h=NLMSG_NEXT(h,remain)){
   if(h->nlmsg_seq!=1||(h->nlmsg_flags&NLM_F_DUMP_INTR)||h->nlmsg_type==NLMSG_ERROR||h->nlmsg_type==NLMSG_OVERRUN)goto done;
   if(h->nlmsg_type==NLMSG_DONE){if(NLMSG_PAYLOAD(h,0)>=sizeof(int)){int err;memcpy(&err,NLMSG_DATA(h),sizeof err);if(err)goto done;}if(found)memcpy(mac,chosen,18);result=found;goto done;}
   if(h->nlmsg_type!=RTM_NEWNEIGH||h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ndmsg)))continue;
   struct ndmsg *d=NLMSG_DATA(h);if(d->ndm_ifindex!=(int)index||d->ndm_family!=family)continue;
   int alen=(int)NLMSG_PAYLOAD(h,sizeof *d);struct rtattr *a=(struct rtattr*)((char*)d+NLMSG_ALIGN(sizeof *d));const unsigned char *dst=NULL,*ll=NULL;
   for(;RTA_OK(a,alen);a=RTA_NEXT(a,alen)){if(a->rta_type==NDA_DST&&RTA_PAYLOAD(a)==(size_t)len)dst=RTA_DATA(a);if(a->rta_type==NDA_LLADDR&&RTA_PAYLOAD(a)==6)ll=RTA_DATA(a);}
   if(alen||!dst||memcmp(dst,ip,(size_t)len))continue;
   if(d->ndm_state!=NUD_REACHABLE||!ll||(d->ndm_flags&NTF_PROXY)){result=0;goto done;}
   char raw[18],normalized[18];snprintf(raw,sizeof raw,"%02x:%02x:%02x:%02x:%02x:%02x",ll[0],ll[1],ll[2],ll[3],ll[4],ll[5]);
   if(!nf_mac_normalize(raw,normalized)||(found&&strcmp(chosen,normalized))){result=0;goto done;}memcpy(chosen,normalized,18);found=1;
  }if(remain)goto done;
 }
 done:close(fd);return result;
}
