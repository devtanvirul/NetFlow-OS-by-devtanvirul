/* SPDX-License-Identifier: GPL-3.0-or-later */
#define NF_RUNTIME_FW4_READBACK 1
#define NF_RUNTIME_WIRED_UPLINK 1
#define NF_NDS_ENABLED 1
#define main nf_runtime_original_main
#include "../src/runtime.c"
#undef main
#include <assert.h>
int main(int argc,char **argv){
 assert(argc==4);
 service *c=calloc(1,sizeof *c);assert(c);c->json=malloc(CAP+1);assert(c->json);
 c->managed=1;
 int64_t end=mono(NULL)+4000;
 pid_t pid=(pid_t)strtol(argv[1],NULL,10);
 char report[512];int n=snprintf(report,sizeof report,
  "{\"opennds\":{\"instances\":{\"instance1\":{\"running\":true,\"pid\":%ld}}}}",(long)pid);
 assert(n>0&&(size_t)n<sizeof report);
 pid_t observed=0;
 assert(nf_service_inventory_parse(NF_SERVICE_OPENNDS,report,(size_t)n,&observed)==NF_SERVICE_RUNNING&&observed==pid);
 assert(nf_service_inventory_parse(NF_SERVICE_OPENNDS,"{}",2,&observed)==NF_SERVICE_UNREGISTERED);
 assert(nf_nds_config_observe(end)==(!strcmp(argv[2],"config-ok")));
 assert(execute(RUNTIME_TABLES,NULL,c->json,16385));
 assert(nf_runtime_nds_table_parse(c->json,strlen(c->json))==(!strcmp(argv[3],"table-ok")));
 uint64_t token=0;
 int live=nf_opennds_generation(pid,end,&token);
 c->nds_pid=pid;c->nds_generation=token;
 assert(runtime_nds_same(c,end)==live);
 if(live){
  assert(token);
  c->nds_generation^=1;
  assert(!runtime_nds_same(c,end));
 }else assert(!token);
 c->nds_pid=getpid();c->nds_generation=token;
 assert(!runtime_nds_same(c,end));
 free(c->json);free(c);
 printf("PASS: sampled NDS config/table/instance contract, live=%d\n",live);
 return live?0:3;
}
