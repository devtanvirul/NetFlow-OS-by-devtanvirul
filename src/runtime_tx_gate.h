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
static inline int nf_runtime_tx_enter(int state,int *held){
 if(!held)return -1;
 *held=-1;
 struct stat st,actual,path;
 if(fstat(state,&st)||!nf_runtime_tx_private_dir(&st))return -1;
 int enabled=0;
 if(!fstatat(state,"tx-recovery-enabled",&st,AT_SYMLINK_NOFOLLOW)){
  if(!S_ISREG(st.st_mode)||st.st_uid!=geteuid()||st.st_nlink!=1||(st.st_mode&07777)!=0600)return -1;
  enabled=1;
 }else if(errno!=ENOENT)return -1;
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
 const char *const markers[]={"live.pending","live.confirmed","live.rolledback"};
 for(unsigned i=0;i<3;i++){
  /* Any object at a marker name blocks policy, including a broken link. */
  if(!fstatat(d,markers[i],&st,AT_SYMLINK_NOFOLLOW)){rc=0;goto done;}
  if(errno!=ENOENT)goto done;
 }
 *held=d;return 1;
 done:close(d);return rc;
}
static inline void nf_runtime_tx_leave(int *held){
 if(held&&*held>=0){close(*held);*held=-1;}
}
#endif
