#include "labexec.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static int run(const char *s,char *out,size_t n,unsigned timeout){FILE *f=tmpfile();assert(f&&fputs(s,f)>=0);int ok=nf_lab_exec(NF_NFT_APPLY,f,out,n,timeout);fclose(f);return ok;}
int main(void){char b[128];assert(!nf_lab_exec(NF_NFT_COUNTERS,NULL,b,sizeof b,1000));if(!nf_lab_enter()){puts("SKIP: isolated network namespace unavailable");return 77;}assert(!nf_lab_enter());assert(nf_lab_exec(NF_NFT_COUNTERS,NULL,b,sizeof b,1000)&&!strcmp(b,"counter-fixture\n"));assert(run("ok\n",b,sizeof b,1000)&&!strcmp(b,"ok\n"));assert(!run("bad\n",b,sizeof b,1000)&&!*b);assert(!run("hang\n",b,sizeof b,100)&&!*b);assert(!run("large\n",b,sizeof b,1000)&&!*b);puts("isolated executor fixture tests passed");return 0;}
