/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "native_readback_review.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#define ADMIN "[\"/usr/sbin/uhttpd\",\"-f\",\"-h\",\"/usr/share/netflow-candidate/www/admin\",\"-s\",\"192.168.1.1:443\",\"-C\",\"/etc/netflow/identity/admin.crt\",\"-K\",\"/etc/netflow/identity/admin.key\",\"-x\",\"/cgi-bin\",\"-S\",\"-D\",\"-n\",\"8\",\"-t\",\"15\"]"
#define PORTAL "[\"/usr/sbin/uhttpd\",\"-f\",\"-h\",\"/usr/share/netflow-candidate/www/portal\",\"-p\",\"10.77.30.1:8080\",\"-x\",\"/cgi-bin\",\"-S\",\"-D\",\"-n\",\"8\",\"-t\",\"15\"]"
#define BEGIN "{\"netflow-web\":{\"instances\":{"
#define A "\"admin\":{\"running\":true,\"pid\":42,\"command\":" ADMIN "}"
#define P "\"portal\":{\"running\":true,\"pid\":43,\"command\":" PORTAL "}"
#define END "}}}"
static const char valid[]=BEGIN A "," P END;
static int64_t ms(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;}
static void reject(const char *json){
 nf_web_pids p={9,9};assert(nf_web_service_parse(json,strlen(json),&p)==NF_SERVICE_UNKNOWN&&!p.admin&&!p.portal);
}
int main(int argc,char **argv){
 if(argc>1){
  assert(argc==5&&!strcmp(argv[0],"/bin/ubus")&&!strcmp(argv[1],"call")&&!strcmp(argv[2],"service")&&!strcmp(argv[3],"list"));
  if(!strcmp(argv[4],"{\"name\":\"uhttpd\"}")){puts("{}");return 0;}
  assert(!strcmp(argv[4],"{\"name\":\"netflow-web\"}"));puts(valid);return 0;
 }
 nf_web_pids p;
 assert(nf_web_service_parse(valid,strlen(valid),&p)==NF_SERVICE_RUNNING&&p.admin==42&&p.portal==43);
 assert(nf_web_service_parse("{}",2,&p)==NF_SERVICE_UNREGISTERED&&!p.admin&&!p.portal);
 reject(BEGIN A END);reject(BEGIN A "," P "," P END);
 reject(BEGIN A ",\"portal\":{\"running\":true,\"pid\":42,\"command\":" PORTAL "}" END);
 reject(BEGIN A ",\"portal\":{\"running\":true,\"pid\":43,\"command\":" ADMIN "}" END);
 reject(BEGIN A ",\"portal\":{\"running\":false,\"pid\":43,\"command\":" PORTAL "}" END);
 assert(nf_native_web_inventory(&p,ms()+1500)==NF_SERVICE_RUNNING&&p.admin==42&&p.portal==43);
 assert(nf_native_web_inventory(&p,0)==NF_SERVICE_UNKNOWN&&!p.admin&&!p.portal);
 puts("PASS: exact dedicated admin/portal procd argv and PID inventory, malformed/swap/duplicate rejection and fixed readback");
 return 0;
}
