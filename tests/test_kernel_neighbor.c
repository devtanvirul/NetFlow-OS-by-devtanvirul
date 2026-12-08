#include "network.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>
/* Run only in a disposable namespace with test bridge/neighbor fixtures. */
int main(void){char m[18]={0};assert(nf_kernel_resolve("192.0.2.2",m,NULL)==1&&!strcmp(m,"02:00:00:00:00:01"));assert(nf_kernel_resolve("192.0.2.3",m,NULL)==0);assert(nf_kernel_resolve("192.0.2.4",m,NULL)==0);puts("real kernel neighbor lookup tests passed");return 0;}
