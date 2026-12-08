#define _GNU_SOURCE
#include "labexec.h"
#include <sched.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <string.h>
#ifndef NF_NFT_PATH
#define NF_NFT_PATH "/usr/sbin/nft"
#endif
static int entered;
static struct stat isolated;
int nf_lab_enter(void){struct stat before,after;if(entered||stat("/proc/self/ns/net",&before)||unshare(CLONE_NEWNET)||stat("/proc/self/ns/net",&after))return 0;if(before.st_dev==after.st_dev&&before.st_ino==after.st_ino)return 0;isolated=after;entered=1;return 1;}
static long long ms(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;return (long long)t.tv_sec*1000+t.tv_nsec/1000000;}
int nf_lab_exec(nf_lab_op op,FILE *batch,char *out,size_t cap,unsigned timeout){
 struct stat st;if(out&&cap)out[0]=0;if(!entered||stat("/proc/self/ns/net",&st)||st.st_dev!=isolated.st_dev||st.st_ino!=isolated.st_ino||!out||cap<2||cap>4194305||timeout<1||timeout>5000||op<NF_NFT_CHECK||op>NF_NFT_COUNTERS)return 0;
 int input=-1;if(op!=NF_NFT_COUNTERS){if(!batch||fflush(batch)||fseek(batch,0,SEEK_SET))return 0;input=fileno(batch);if(fstat(input,&st)||!S_ISREG(st.st_mode)||st.st_size<1||st.st_size>4194304)return 0;}else if(batch)return 0;
 FILE *capture=tmpfile();if(!capture)return 0;int devnull=open("/dev/null",O_RDWR|O_CLOEXEC);if(devnull<0){fclose(capture);return 0;}
 long long start=ms();if(start<0){close(devnull);fclose(capture);return 0;}
 char *const check[]={NF_NFT_PATH,"-c","-f","-",NULL};char *const apply[]={NF_NFT_PATH,"-f","-",NULL};char *const counters[]={NF_NFT_PATH,"-j","list","counters","table","inet","nf_guard",NULL};char *const env[]={"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL=C",NULL};
 pid_t pid=fork();if(pid==0){struct rlimit lim={(rlim_t)(cap-1),(rlim_t)(cap-1)};if(setpgid(0,0)||setrlimit(RLIMIT_FSIZE,&lim)||dup2(input<0?devnull:input,0)<0||dup2(fileno(capture),1)<0||dup2(devnull,2)<0)_exit(126);for(int fd=3;fd<1024;fd++)close(fd);execve(NF_NFT_PATH,op==NF_NFT_CHECK?check:op==NF_NFT_APPLY?apply:counters,env);_exit(127);}
 close(devnull);int status=0,ok=0;if(pid>0){setpgid(pid,pid);for(;;){pid_t r=waitpid(pid,&status,WNOHANG);if(r==pid){ok=WIFEXITED(status)&&WEXITSTATUS(status)==0;break;}if(r<0&&errno!=EINTR)break;long long now=ms();if(now<0||now-start>=timeout){kill(-pid,SIGKILL);kill(pid,SIGKILL);while(waitpid(pid,&status,0)<0&&errno==EINTR){}break;}struct timespec pause={0,10000000};nanosleep(&pause,NULL);}}
 if(ok&&(!fstat(fileno(capture),&st))&&st.st_size>=0&&(size_t)st.st_size<cap&&!fseek(capture,0,SEEK_SET)){size_t n=fread(out,1,(size_t)st.st_size,capture);if(n!=(size_t)st.st_size||ferror(capture)||memchr(out,0,n))ok=0;else out[n]=0;}else ok=0;
 if(!ok)out[0]=0;
 fclose(capture);return ok;
}
