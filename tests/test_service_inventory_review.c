/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "service_inventory_review.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static void check(const char *s,nf_service_inventory_state expected,pid_t want){
 pid_t pid=999;
 assert(nf_service_inventory_parse(NF_SERVICE_OPENNDS,s,strlen(s),&pid)==expected&&pid==want);
}
int main(void){
 check("{}",NF_SERVICE_UNREGISTERED,0);
 check("{\"opennds\":{\"instances\":{\"instance1\":{\"running\":true,\"pid\":123,\"command\":[\"/usr/bin/opennds\",\"quoted:\\\"value\"]}}}}",NF_SERVICE_RUNNING,123);
 check("{\"opennds\":{\"instances\":{\"instance1\":{\"running\":false,\"pid\":123}}}}",NF_SERVICE_UNKNOWN,0);
 check("{\"opennds\":{\"instances\":{}}}",NF_SERVICE_UNKNOWN,0);
 check("{\"opennds\":{\"instances\":{\"a\":{\"running\":true,\"pid\":2},\"b\":{\"running\":true,\"pid\":3}}}}",NF_SERVICE_UNKNOWN,0);
 check("{\"opennds\":{\"instances\":{\"a\":{\"running\":false,\"running\":true,\"pid\":2}}}}",NF_SERVICE_UNKNOWN,0);
 check("{\"opennds\":{\"instances\":{\"a\":{\"running\":true,\"pid\":2,\"pid\":3}}}}",NF_SERVICE_UNKNOWN,0);
 check("{\"opennds\":{\"instances\":{\"a\":{\"running\":true,\"p\\u0069d\":2}}}}",NF_SERVICE_UNKNOWN,0);
 check("{\"opennds\":{\"instances\":{\"a\":{\"running\":true,\"pid\":\"2\"}}}}",NF_SERVICE_UNKNOWN,0);
 check("{\"opennds\":{\"instances\":{\"a\":{\"running\":1,\"pid\":2}}}}",NF_SERVICE_UNKNOWN,0);
 check("{\"opennds\":{\"instances\":{\"a\":{\"running\":true,\"pid\":2147483648}}}}",NF_SERVICE_UNKNOWN,0);
 check("{\"opennds\":{\"instances\":{\"a\":{\"running\":true,\"pid\":1}}}}",NF_SERVICE_UNKNOWN,0);
 check("{\"dnsmasq\":{\"instances\":{\"a\":{\"running\":true,\"pid\":2}}}}",NF_SERVICE_UNKNOWN,0);
 check("{\"opennds\":{},\"dnsmasq\":{}}",NF_SERVICE_UNKNOWN,0);
 check("{}{}",NF_SERVICE_UNKNOWN,0);
 check("{",NF_SERVICE_UNKNOWN,0);
 check("[]",NF_SERVICE_UNKNOWN,0);
 pid_t pid=999;
 const char embedded[]={'{','}',0,'x'};
 assert(nf_service_inventory_parse(NF_SERVICE_OPENNDS,embedded,sizeof embedded,&pid)==NF_SERVICE_UNKNOWN&&!pid);
 const char *dns="{\"dnsmasq\":{\"instances\":{\"cfg123\":{\"running\":true,\"pid\":42}}}}";
 assert(nf_service_inventory_parse(NF_SERVICE_DNSMASQ,dns,strlen(dns),&pid)==NF_SERVICE_RUNNING&&pid==42);
 puts("PASS: filtered native inventory parser, unique running PID, explicit unregistered state and malformed/ambiguous/duplicate rejection");
 return 0;
}
