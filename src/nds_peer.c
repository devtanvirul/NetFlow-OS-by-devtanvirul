/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include "nds_peer.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>
#ifdef NF_NDS_PEER_FIXTURE
#define DIR "."
#define PATH "ndsctl.sock"
#else
#define DIR "/tmp"
#define PATH "/tmp/ndsctl.sock"
#endif
static int64_t ms(void){
 struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
 return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int before(int64_t end){int64_t now=ms();return now>=0&&now<end;}
static int wait_for(int fd,short events,int64_t end){
 for(;;){
  int64_t now=ms();if(now<0||now>=end)return 0;
  struct pollfd p={.fd=fd,.events=events};
  int n=poll(&p,1,(int)(end-now));
  if(n<0&&errno==EINTR)continue;
  return n==1&&!(p.revents&(POLLNVAL|POLLERR))&&(p.revents&(events|POLLHUP));
 }
}
static int same(const struct stat *a,const struct stat *b){
 return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_mode==b->st_mode&&a->st_uid==b->st_uid&&a->st_nlink==b->st_nlink;
}
static int private_object(const struct stat *st,int socket){
 return (socket?S_ISSOCK(st->st_mode):S_ISREG(st->st_mode))&&st->st_uid==0&&
   (st->st_mode&07777)==0600&&st->st_nlink==1;
}
static int mac_ok(const char *s){
 if(!s||strlen(s)!=17)return 0;
 for(unsigned i=0;i<17;i++){
  if(i%3==2){if(s[i]!=':')return 0;}
  else if(!strchr("0123456789abcdef",s[i]))return 0;
 }
 return 1;
}
int nf_nds_peer_request(pid_t pid,nf_nds_peer_op op,const char *mac,char *out,size_t cap,int64_t end){
 if(!out||cap<5||cap>1048577)return 0;
 out[0]=0;
 int64_t start=ms();if(geteuid()!=0||pid<=1||start<0||end<=start||start>INT64_MAX-1000)return 0;
 if(end>start+1000)end=start+1000;
 char request[64];int n;
 if(op==NF_NDS_PEER_JSON){if(mac)return 0;n=snprintf(request,sizeof request,"json\r\n\r\n");}
 else if((op==NF_NDS_PEER_AUTH||op==NF_NDS_PEER_DEAUTH)&&mac_ok(mac))
  n=snprintf(request,sizeof request,"%s %s\r\n\r\n",op==NF_NDS_PEER_AUTH?"auth":"deauth",mac);
 else return 0;
 if(n<=0||(size_t)n>=sizeof request)return 0;
 int dir=-1,lock=-1,fd=-1,ok=0;struct stat d,l,ls,s,again;
 dir=open(DIR,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(dir<0||fstat(dir,&d)||!S_ISDIR(d.st_mode)||d.st_uid!=0||((d.st_mode&022)&&!(d.st_mode&S_ISVTX)))goto done;
 /* Upstream ndsctl uses lockf, a POSIX record lock, not flock.
  * Never wait for it or truncate/remove the shared lock file. */
 lock=openat(dir,"ndsctl.lock",O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
 struct flock fl={.l_type=F_WRLCK,.l_whence=SEEK_SET};
 if(lock<0||fstat(lock,&l)||!private_object(&l,0)||fcntl(lock,F_SETLK,&fl)||
    fstatat(dir,"ndsctl.lock",&ls,AT_SYMLINK_NOFOLLOW)||!same(&l,&ls)||
    fstatat(dir,"ndsctl.sock",&s,AT_SYMLINK_NOFOLLOW)||!private_object(&s,1))goto done;
 fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);if(fd<0)goto done;
 struct sockaddr_un addr={.sun_family=AF_UNIX};
 memcpy(addr.sun_path,PATH,sizeof PATH);
 if(connect(fd,(struct sockaddr *)&addr,sizeof addr)){
  if(errno!=EINPROGRESS||!wait_for(fd,POLLOUT,end))goto done;
  int err=0;socklen_t size=sizeof err;
  if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&err,&size)||size!=sizeof err||err)goto done;
 }
 struct ucred cred;socklen_t clen=sizeof cred;
 if(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&cred,&clen)||clen!=sizeof cred||cred.uid!=0||cred.pid!=pid||
    fstatat(dir,"ndsctl.sock",&again,AT_SYMLINK_NOFOLLOW)||!same(&s,&again)||!before(end))goto done;
 /* One small frame, as in pinned upstream; partial sends fail closed. */
 if(send(fd,request,(size_t)n,MSG_NOSIGNAL)!=n)goto done;
 size_t used=0;
 for(;;){
  if(!before(end)||used>=cap-1||!wait_for(fd,POLLIN,end))goto done;
  ssize_t got=recv(fd,out+used,cap-1-used,0);
  if(got<0&&(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK))continue;
  if(got<0)goto done;
  if(!got)break;
  if(memchr(out+used,0,(size_t)got))goto done;
  used+=(size_t)got;
 }
 if(!used||!before(end)||fstatat(dir,"ndsctl.sock",&again,AT_SYMLINK_NOFOLLOW)||!same(&s,&again)||
    fstatat(dir,"ndsctl.lock",&ls,AT_SYMLINK_NOFOLLOW)||!same(&l,&ls))goto done;
 out[used]=0;
 ok=op==NF_NDS_PEER_JSON||!strcmp(out,"Yes");
 done:if(fd>=0)close(fd);if(lock>=0)close(lock);if(dir>=0)close(dir);
 if(!ok){volatile char *p=out;for(size_t i=0;i<cap;i++)p[i]=0;}
 return ok;
}
