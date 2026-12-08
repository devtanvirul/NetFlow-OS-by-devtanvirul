#include "refresh.h"
#include <stdio.h>
#include <string.h>
int main(int argc,char **argv){
 nf_installed p={1,0,0};
 nf_binding b={{"02:00:00:00:00:01",1,0,0,30},"192.0.2.2"};
 if(argc!=2)return 2;
 if(!strcmp(argv[1],"base"))return nf_nft_render(stdout,"wan","192.0.2.1",&b,1)?0:1;
 if(!strcmp(argv[1],"deny"))return nf_refresh_render(stdout,&p,1,NULL,0,0)?0:1;
 if(!strcmp(argv[1],"grant"))return nf_refresh_render(stdout,&p,1,&b,1,0)?0:1;
 if(!strcmp(argv[1],"short")){b.grant.lease_seconds=2;return nf_refresh_render(stdout,&p,1,&b,1,0)?0:1;}
 return 2;
}
