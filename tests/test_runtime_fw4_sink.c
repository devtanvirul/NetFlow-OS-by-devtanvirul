/* SPDX-License-Identifier: GPL-3.0-or-later */
#define NF_RUNTIME_FW4_READBACK 1
#define main nf_runtime_original_main
#include "../src/runtime.c"
#undef main
#include <assert.h>
/* Invoked only inside a fresh synthetic network namespace by the driver.
 * The real staged sink runs the actual fixed nft command. No DB or router. */
int main(int argc,char **argv){
 assert(argc==2&&(!strcmp(argv[1],"allow")||!strcmp(argv[1],"deny")||!strcmp(argv[1],"layout")));
 service *c=calloc(1,sizeof *c);assert(c);
 c->json=malloc(CAP+1);assert(c->json);
 if(!strcmp(argv[1],"layout")){assert(layout(c));free(c->json);free(c);return 0;}
 c->tick_start=mono(NULL);assert(c->tick_start>=0);
 FILE *f=tmpfile();assert(f&&fputs("# fixture heartbeat only\n",f)>=0);
 int expected=!strcmp(argv[1],"allow");
 assert((runtime_fw4_ok(c->json)&&runtime_guards_ok(c->json,runtime_wan(c)))==expected);
 assert(sink(f,c)==expected);
 fclose(f);free(c->json);free(c);
 return 0;
}
