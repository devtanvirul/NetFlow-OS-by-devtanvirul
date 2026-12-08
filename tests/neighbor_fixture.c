/* Host-only fixture; never link into production. */
#include "network.h"
#include <string.h>
int nf_kernel_resolve(const char *peer,char mac[18],void *ctx){(void)ctx;if(!strcmp(peer,"192.0.2.4")){memcpy(mac,"02:00:00:00:00:aa",18);return 1;}if(strcmp(peer,"192.0.2.2"))return 0;memcpy(mac,"04:00:00:00:00:aa",18);return 1;}
