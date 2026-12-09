/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "nds_peer.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
int main(int argc,char **argv){
 assert(argc==6);
 pid_t pid=(pid_t)strtol(argv[1],NULL,10);
 int op=atoi(argv[2]),want=atoi(argv[3]);
 size_t cap=(size_t)atoi(argv[4]);assert(cap>=5&&cap<=4096);
 const char *mac=strcmp(argv[5],"-")?argv[5]:NULL;
 char out[4096];memset(out,'x',sizeof out);
 struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));
 int64_t end=(int64_t)t.tv_sec*1000+t.tv_nsec/1000000+1000;
 int ok=nf_nds_peer_request(pid,(nf_nds_peer_op)op,mac,out,cap,end);
 assert(ok==want);
 if(!ok)assert(!out[0]);
 else if(op)assert(!strcmp(out,"Yes"));
 else assert(!strcmp(out,"{}"));
 puts("PASS: socket request contract");
 return 0;
}
