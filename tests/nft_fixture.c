/* Fake tool for lab executor bounds only; never ship. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc,char **argv){if(argc==7&&!strcmp(argv[1],"-j")){puts("counter-fixture");return 0;}char buf[64]={0};if(!fgets(buf,sizeof buf,stdin))return 2;if(!strcmp(buf,"hang\n")){sleep(10);return 0;}if(!strcmp(buf,"large\n")){for(int i=0;i<10000;i++)putchar('x');return 0;}if(!strcmp(buf,"bad\n"))return 3;puts("ok");return 0;}
