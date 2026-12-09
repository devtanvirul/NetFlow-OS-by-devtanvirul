/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Include candidate only in this isolated unit executable to exercise private parsers. */
#include "../src/uplink_observation.c"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
static unsigned clock_calls, fail_at;
int __real_clock_gettime(clockid_t id,struct timespec *t);
int __wrap_clock_gettime(clockid_t id,struct timespec *t){
 if(id==CLOCK_MONOTONIC&&++clock_calls==fail_at)return -1;
 return __real_clock_gettime(id,t);
}
union packet {struct nlmsghdr h; unsigned char buf[256];};
static void attr(union packet *p,unsigned short type,const void *data,size_t size){
 size_t offset=NLMSG_ALIGN(p->h.nlmsg_len);
 struct rtattr *a=(struct rtattr *)(p->buf+offset);
 assert(offset+RTA_SPACE(size)<=sizeof p->buf);
 a->rta_type=type;a->rta_len=(unsigned short)RTA_LENGTH(size);
 memcpy(RTA_DATA(a),data,size);p->h.nlmsg_len=(unsigned)(offset+RTA_SPACE(size));
}
static union packet addr(void){
 union packet p={0};p.h.nlmsg_len=NLMSG_LENGTH(sizeof(struct ifaddrmsg));
 struct ifaddrmsg *m=NLMSG_DATA(&p.h);m->ifa_family=AF_INET;m->ifa_index=7;m->ifa_prefixlen=24;m->ifa_scope=RT_SCOPE_UNIVERSE;
 struct in_addr a;assert(inet_pton(AF_INET,"198.51.100.2",&a)==1);
 attr(&p,IFA_LOCAL,&a,sizeof a);attr(&p,IFA_ADDRESS,&a,sizeof a);return p;
}
static union packet rt(void){
 union packet p={0};p.h.nlmsg_len=NLMSG_LENGTH(sizeof(struct rtmsg));
 struct rtmsg *m=NLMSG_DATA(&p.h);m->rtm_family=AF_INET;m->rtm_table=RT_TABLE_MAIN;m->rtm_type=RTN_UNICAST;
 unsigned i=7;struct in_addr a;assert(inet_pton(AF_INET,"198.51.100.1",&a)==1);
 attr(&p,RTA_OIF,&i,sizeof i);attr(&p,RTA_GATEWAY,&a,sizeof a);return p;
}
static int aok(union packet *p){struct snapshot s={.index=7};return address(&p->h,&s);}
static int rok(union packet *p){struct snapshot s={.index=7};return route(&p->h,&s);}
static union packet policy(unsigned char table,unsigned priority){
 union packet p={0};p.h.nlmsg_len=NLMSG_LENGTH(sizeof(struct fib_rule_hdr));
 struct fib_rule_hdr *m=NLMSG_DATA(&p.h);m->family=AF_INET;m->table=table;m->action=FR_ACT_TO_TBL;
 if(priority)attr(&p,FRA_PRIORITY,&priority,sizeof priority);
 return p;
}
static void policy_tests(void){
 struct snapshot s={0};
 union packet p=policy(RT_TABLE_LOCAL,0);assert(rule(&p.h,&s));
 p=policy(RT_TABLE_MAIN,32766);assert(rule(&p.h,&s));
 p=policy(RT_TABLE_DEFAULT,32767);assert(rule(&p.h,&s)&&s.rules==7);
 assert(!rule(&p.h,&s));
 unsigned v=0;
 s.rules=0;p=policy(RT_TABLE_MAIN,100);assert(!rule(&p.h,&s));
 p=policy(100,32766);assert(!rule(&p.h,&s));
 p=policy(RT_TABLE_MAIN,32766);attr(&p,FRA_FWMARK,&v,sizeof v);assert(!rule(&p.h,&s));
 p=policy(RT_TABLE_MAIN,32766);attr(&p,FRA_SUPPRESS_PREFIXLEN,&v,sizeof v);assert(!rule(&p.h,&s));
 p=policy(RT_TABLE_MAIN,32766);((struct fib_rule_hdr*)NLMSG_DATA(&p.h))->src_len=24;assert(!rule(&p.h,&s));
 p=policy(RT_TABLE_MAIN,32766);attr(&p,FRA_PRIORITY,&v,sizeof v);assert(!rule(&p.h,&s));
 p=policy(RT_TABLE_MAIN,32766);v=UINT32_MAX;attr(&p,FRA_SUPPRESS_PREFIXLEN,&v,sizeof v);assert(rule(&p.h,&s));
 puts("PASS: canonical IPv4 policy rules and fail-closed selector/priority fixtures");
}
int main(int argc,char **argv){
 policy_tests();
 union packet p=addr();assert(aok(&p));
 p=addr();p.h.nlmsg_len=NLMSG_LENGTH(sizeof(struct ifaddrmsg))-1;assert(!aok(&p));
 p=addr();unsigned bad=IFA_F_TENTATIVE;attr(&p,IFA_FLAGS,&bad,sizeof bad);assert(!aok(&p));
 p=addr();bad=0;attr(&p,IFA_FLAGS,&bad,sizeof bad);attr(&p,IFA_FLAGS,&bad,sizeof bad);assert(!aok(&p));
 p=addr();attr(&p,IFA_LOCAL,&bad,sizeof bad);assert(!aok(&p));
 p=addr();struct ifa_cacheinfo cache={0};attr(&p,IFA_CACHEINFO,&cache,sizeof cache);assert(!aok(&p));
 p=addr();p.h.nlmsg_len--;assert(!aok(&p));
 p=rt();assert(rok(&p));
 p=rt();p.h.nlmsg_len=NLMSG_LENGTH(sizeof(struct rtmsg))-1;assert(!rok(&p));
 p=rt();attr(&p,RTA_OIF,&bad,sizeof bad);assert(!rok(&p));
 p=rt();attr(&p,RTA_NH_ID,&bad,sizeof bad);assert(!rok(&p));
 p=rt();((struct rtmsg*)NLMSG_DATA(&p.h))->rtm_flags=RTNH_F_LINKDOWN;assert(!rok(&p));
 p=rt();p.h.nlmsg_len--;assert(!rok(&p));
 puts("PASS: native parser valid baseline and malformed/duplicate/deprecated/unsupported observations");
 if(argc==2){
  /* Actual kernel namespace with a stable dummy link; fail each observed clock
     read, including the final read after matching dumps. */
  clock_calls=0;fail_at=0;assert(nf_observe_uplink_ipv4(argv[1],0)==NF_UPLINK_IPV4_CLEAR);
  unsigned total=clock_calls;assert(total>=6&&total<1024);
  for(unsigned i=1;i<=total;i++){clock_calls=0;fail_at=i;assert(nf_observe_uplink_ipv4(argv[1],0)==NF_UPLINK_IPV4_INVALID);}
  fail_at=0;assert(nf_observe_uplink_ipv4(argv[1],0)==NF_UPLINK_IPV4_CLEAR);
  puts("PASS: injected clock failure at every observed read including final clock");
 }
 return 0;
}
