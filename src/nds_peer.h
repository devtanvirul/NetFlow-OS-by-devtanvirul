/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_NDS_PEER_H
#define NF_NDS_PEER_H
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
typedef enum {NF_NDS_PEER_JSON=0,NF_NDS_PEER_AUTH=1,NF_NDS_PEER_DEAUTH=2} nf_nds_peer_op;
/* Fixed local socket, exact root peer PID, upstream record lock, bounded
 * single request, no shell. Caller verifies executable generation around
 * the call. Mutation success requires exactly Yes and EOF. */
int nf_nds_peer_request(pid_t,nf_nds_peer_op,const char *,char *,size_t,int64_t);
#endif
