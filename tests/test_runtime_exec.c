/* SPDX-License-Identifier: GPL-3.0-or-later */
#define NF_RUNTIME_EXEC_FIXTURE 1
#define main nf_runtime_original_main
#include "../src/runtime.c"
#undef main
#include <assert.h>
/* Exercise actual runtime executor with fixed argv routed to this test
 * executable instead of real nft/ip/ndsctl tools. */
int main(int argc,char **argv){
 if(argc>1){
  assert(!getenv("NF_PRIVATE_TEST"));
  assert(fcntl(2048,F_GETFD)<0&&errno==EBADF);
  char cwd[8];assert(getcwd(cwd,sizeof cwd)&&!strcmp(cwd,"/"));
  if(!strcmp(argv[0],NF_NDSCTL_PATH)){
   assert(argc==2&&!strcmp(argv[1],"json"));
   assert(write(1,"{}",2)==2);return 0;
  }
  if(!strcmp(argv[0],NF_IP_PATH)){
   assert(argc==7&&!strcmp(argv[1],"-j")&&!strcmp(argv[2],"-4")&&!strcmp(argv[6],"br-subscriber"));
   assert(write(1,"1234567",7)==7);return 0;
  }
  assert(!strcmp(argv[0],NF_NFT_PATH));
  if(argc==3&&!strcmp(argv[1],"-f")){
   char buf[16];assert(read(0,buf,sizeof buf)==3&&!memcmp(buf,"abc",3));return 0;
  }
  if(argc==7&&!strcmp(argv[3],"set")){
   assert(write(1,"a\0b",3)==3);return 0;
  }
  if(argc==7&&!strcmp(argv[3],"counters")){
   struct timespec delay={3,0};nanosleep(&delay,NULL);return 0;
  }
  return 1;
 }
 assert(!setenv("NF_PRIVATE_TEST","synthetic",1));
 int fd=open("/dev/null",O_RDONLY);assert(fd>=0);
 assert(dup2(fd,2048)==2048);if(fd!=2048)close(fd);
 char out[64];
 assert(execute(NDS_JSON,NULL,out,sizeof out)&&!strcmp(out,"{}"));
 assert(!execute(NEIGHBORS,NULL,out,8)&&out[0]==0);
 assert(execute(NEIGHBORS,NULL,out,9)&&!strcmp(out,"1234567"));
 assert(!execute(GATE,NULL,out,sizeof out)&&out[0]==0);
 FILE *f=tmpfile();assert(f&&fputs("abc",f)>=0);
 assert(execute(APPLY,f,out,sizeof out)&&out[0]==0);fclose(f);
 int64_t start=mono(NULL);
 assert(!execute(COUNTERS,NULL,out,sizeof out)&&out[0]==0);
 int64_t elapsed=mono(NULL)-start;
 assert(elapsed>=1900&&elapsed<2800);
 close(2048);
 puts("PASS: actual runtime executor clean argv/environment/cwd, high descriptor closure, saturated/NUL output rejection and deadline cleanup");
 return 0;
}
