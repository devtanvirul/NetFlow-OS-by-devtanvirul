/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_RUNTIME_TX_GATE_H
#define NF_RUNTIME_TX_GATE_H
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
/* Shared reader lease, same directory inode as recovery writer flock.
 * 1: policy may proceed while held; 0: busy/pending/receipt, pause;
 * -1: ambiguous or unsafe state, fail closed. Existing nontransactional
 * installations with neither journal nor recovery marker retain behavior.
 * Provision journal before enabling either cooperating service. Root
 * writers replacing directories or ignoring flock remain unqualified. */
static inline int nf_runtime_tx_private_dir(const struct stat *s){
 return S_ISDIR(s->st_mode)&&s->st_uid==geteuid()&&(s->st_mode&07777)==0700;
}
/* Persistent empty private file, ephemeral kernel lock. No disk flag can
 * falsely survive a watcher crash. Caller owns journal lock. */
static inline int nf_runtime_ready_file(int j,int create){
 int fd=openat(j,"watch.ready",O_RDWR|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK|(create?O_CREAT:0),0600);
 if(fd<0)return -1;
 struct stat a,b;
 if(fstat(fd,&a)||!S_ISREG(a.st_mode)||a.st_uid!=geteuid()||a.st_nlink!=1||
    (a.st_mode&07777)!=0600||a.st_size!=0||
    fstatat(j,"watch.ready",&b,AT_SYMLINK_NOFOLLOW)||a.st_dev!=b.st_dev||a.st_ino!=b.st_ino){
  close(fd);errno=EINVAL;return -1;
 }
 return fd;
}
static inline int nf_runtime_ready_publish(int j){
 int fd=nf_runtime_ready_file(j,1);
 if(fd<0)return -1;
 if(flock(fd,LOCK_EX|LOCK_NB)){close(fd);return -1;}
 return fd;
}
/* 1: live exclusive readiness lock; 0: no live readiness; -1: unsafe.
 * Never create this file from the runtime. Cooperating watcher alone
 * publishes readiness after recovery; root bypass is not qualified. */
static inline int nf_runtime_ready_sample(int j){
 int fd=nf_runtime_ready_file(j,0);
 if(fd<0)return errno==ENOENT?0:-1;
 int rc;
 if(!flock(fd,LOCK_SH|LOCK_NB))rc=0;
 else rc=(errno==EWOULDBLOCK||errno==EAGAIN)?1:-1;
 close(fd);return rc;
}
static inline int nf_runtime_tx_enabled(int state){
 struct stat st;
 if(!fstatat(state,"tx-recovery-enabled",&st,AT_SYMLINK_NOFOLLOW))
  return S_ISREG(st.st_mode)&&st.st_uid==geteuid()&&st.st_nlink==1&&(st.st_mode&07777)==0600?1:-1;
 return errno==ENOENT?0:-1;
}
static inline int nf_runtime_tx_enter(int state,int *held){
 if(!held)return -1;
 *held=-1;
 struct stat st,actual,path;
 if(fstat(state,&st)||!nf_runtime_tx_private_dir(&st))return -1;
 int enabled=nf_runtime_tx_enabled(state);if(enabled<0)return -1;
 int d=openat(state,"uci-journal",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(d<0)return errno==ENOENT&&!enabled?1:-1;
 int rc=-1;
 if(fstat(d,&actual)||!nf_runtime_tx_private_dir(&actual))goto done;
 if(flock(d,LOCK_SH|LOCK_NB)){
  if(errno==EWOULDBLOCK||errno==EAGAIN)rc=0;
  goto done;
 }
 if(fstatat(state,"uci-journal",&path,AT_SYMLINK_NOFOLLOW)||
    !nf_runtime_tx_private_dir(&path)||actual.st_dev!=path.st_dev||actual.st_ino!=path.st_ino)goto done;
 const char *const markers[]={"live.pending","live.confirmed","live.rolledback","live.release"};
 for(unsigned i=0;i<4;i++){
  /* Any object at a marker name blocks policy, including a broken link. */
  if(!fstatat(d,markers[i],&st,AT_SYMLINK_NOFOLLOW)){rc=0;goto done;}
  if(errno!=ENOENT)goto done;
 }
 if(enabled&&(rc=nf_runtime_ready_sample(d))!=1)goto done;
 *held=d;return 1;
 done:close(d);return rc;
}
static inline void nf_runtime_tx_leave(int *held){
 if(held&&*held>=0){close(*held);*held=-1;}
}
#endif
