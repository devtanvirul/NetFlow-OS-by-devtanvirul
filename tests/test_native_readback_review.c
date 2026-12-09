/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "native_readback_review.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>
static int64_t ms(void){
 struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));
 return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
int main(int argc,char **argv){
 if(argc>1){
  assert(!getenv("NF_PRIVATE_TEST")&&fcntl(99,F_GETFD)<0);
  if(!strcmp(argv[0],"/usr/sbin/nft")){
   assert(argc==4&&!strcmp(argv[1],"-j")&&!strcmp(argv[2],"list")&&!strcmp(argv[3],"ruleset"));
   puts("{\"nftables\":[{\"metainfo\":{\"json_schema_version\":1}},{\"table\":{\"family\":\"inet\",\"name\":\"nf_topology_guard\"}},{\"chain\":{\"family\":\"inet\",\"table\":\"nf_topology_guard\",\"name\":\"forward\",\"type\":\"filter\",\"hook\":\"forward\",\"prio\":-30,\"policy\":\"drop\"}},{\"table\":{\"family\":\"bridge\",\"name\":\"nf_topology_guard_l2\"}},{\"chain\":{\"family\":\"bridge\",\"table\":\"nf_topology_guard_l2\",\"name\":\"forward\",\"type\":\"filter\",\"hook\":\"forward\",\"prio\":-30,\"policy\":\"drop\"}}]}");
   return 0;
  }
  if(!strcmp(argv[0],"/bin/ubus")){
   assert(argc==5&&!strcmp(argv[1],"call")&&!strcmp(argv[2],"service")&&!strcmp(argv[3],"list"));
   if(!strcmp(argv[4],"{\"name\":\"dnsmasq\"}")){
    puts("{\"dnsmasq\":{\"instances\":{\"a\":{\"running\":true,\"pid\":42}}}}");return 0;
   }
   assert(!strcmp(argv[4],"{\"name\":\"opennds\"}"));
   /* Valid empty JSON plus whitespace, exactly the capture file limit.
    * Successful child status must not make saturated output authoritative. */
   assert(fwrite("{}",1,2,stdout)==2);
   for(unsigned i=2;i<65536;i++)assert(putchar(' ')!=EOF);
   assert(!fflush(stdout));return 0;
  }
  assert(!strcmp(argv[0],"/usr/libexec/netflow-candidate/reconcile-nds")&&argc==2&&!strcmp(argv[1],"--nds-ready"));
  struct timespec pause={0,300000000};
  nanosleep(&pause,NULL);return 0;
 }
 assert(!setenv("NF_PRIVATE_TEST","fixture",1));
 int fd=open("/dev/null",O_RDONLY);assert(fd>=0&&dup2(fd,99)==99);close(fd);
 nf_nft_guard_inventory g={99};pid_t pid=99;
 assert(nf_native_guard_observe(&g,ms()+1500)&&g.nds_present==0);
 assert(nf_native_service_pid(NF_SERVICE_DNSMASQ,&pid,ms()+1500)==NF_SERVICE_RUNNING&&pid==42);
 assert(nf_native_service_pid(NF_SERVICE_OPENNDS,&pid,ms()+1500)==NF_SERVICE_UNKNOWN&&!pid);
 assert(nf_native_service_pid((nf_service_name)0,&pid,ms()+1500)==NF_SERVICE_UNKNOWN&&!pid);
 assert(!nf_native_guard_observe(&g,0)&&!g.nds_present);
 assert(nf_native_nds_control_ready(ms()+1500));
 assert(!nf_native_nds_control_ready(ms()+50));
 close(99);
 puts("PASS: fixed read-only argv, isolated environment/FDs, native parser routing, saturated capture and deadline rejection");
 return 0;
}
