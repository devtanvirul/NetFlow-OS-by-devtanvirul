#ifndef NF_TRAFFIC_CACHE_H
#define NF_TRAFFIC_CACHE_H
/* Included after _GNU_SOURCE, Linux/OpenWrt only. Private tmpfs, single writer. */
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <time.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#ifndef NF_CACHE_DIR
#define NF_CACHE_DIR "/tmp/netflow-runtime"
#endif
typedef struct {int64_t generation, sampled_at, mono_ms, count, up, down;} nf_traffic_cache;
static inline int64_t nf_cache_clock(void){
 struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
 return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static inline int nf_cache_dir(const char *path,int create){
 if(create&&mkdir(path,0700)&&errno!=EEXIST)return -1;
 int fd=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);struct stat st;
 if(fd<0)return -1;
 if(fstat(fd,&st)||st.st_uid!=geteuid()||(st.st_mode&077)){close(fd);return -1;}
 return fd;
}
static inline int nf_cache_valid(const nf_traffic_cache *v){
 return v->generation>0&&v->sampled_at>=1577836800&&v->sampled_at<=253402214399LL&&v->mono_ms>=0&&v->count>=0&&v->count<=512&&v->up>=0&&v->down>=0&&v->up<=4608000000000000000LL&&v->down<=4608000000000000000LL;
}
static inline void nf_cache_clear(int dir){
 if(dir>=0){unlinkat(dir,"traffic",0);unlinkat(dir,"traffic.new",0);}
}
static inline int nf_cache_write(int dir,const nf_traffic_cache *v){
 if(dir<0||!nf_cache_valid(v))return 0;
 char b[256];int n=snprintf(b,sizeof b,"NF1 %"PRId64" %"PRId64" %"PRId64" %"PRId64" %"PRId64" %"PRId64"\n",v->generation,v->sampled_at,v->mono_ms,v->count,v->up,v->down);
 if(n<=0||(size_t)n>=sizeof b)return 0;
 unlinkat(dir,"traffic.new",0);
 int fd=openat(dir,"traffic.new",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
 if(fd<0)return 0;
 ssize_t k;do{k=write(fd,b,(size_t)n);}while(k<0&&errno==EINTR);
 int ok=close(fd)==0&&k==n;
 if(ok)ok=renameat(dir,"traffic.new",dir,"traffic")==0;
 if(!ok)unlinkat(dir,"traffic.new",0);
 return ok;
}
static inline int nf_cache_read(const char *path,nf_traffic_cache *v){
 int dir=nf_cache_dir(path,0);if(dir<0)return 0;
 int fd=openat(dir,"traffic",O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);close(dir);
 if(fd<0)return 0;
 struct stat st;char b[256];int ok=0;
 if(!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_uid==geteuid()&&!(st.st_mode&077)&&st.st_nlink==1&&st.st_size>0&&st.st_size<(off_t)sizeof b){
  ssize_t n;do{n=read(fd,b,sizeof b-1);}while(n<0&&errno==EINTR);
  if(n==st.st_size&&!memchr(b,0,(size_t)n)){b[n]=0;
   /* Bound decimal tokens before conversion; avoid scanf overflow. */
   const char *p=b;int tokens=0;
   if(!strncmp(p,"NF1 ",4)){p+=4;while(tokens<6){size_t len=strspn(p,"0123456789");if(!len||len>19)break;
     if(len==19&&strncmp(p,"9223372036854775807",19)>0)break;
     p+=len;tokens++;if(*p!=(tokens==6?'\n':' '))break;p++;
    }
    if(tokens==6&&p==b+n&&p[-1]=='\n'&&sscanf(b,"NF1 %"SCNd64" %"SCNd64" %"SCNd64" %"SCNd64" %"SCNd64" %"SCNd64,&v->generation,&v->sampled_at,&v->mono_ms,&v->count,&v->up,&v->down)==6)ok=nf_cache_valid(v);
   }
  }
 }
 close(fd);return ok;
}
#endif
