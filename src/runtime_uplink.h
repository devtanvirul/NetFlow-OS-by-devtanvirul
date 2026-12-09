/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_RUNTIME_UPLINK_H
#define NF_RUNTIME_UPLINK_H
#include "snapshot_profile.h"
#include <sys/stat.h>
typedef struct {nf_snapshot_profile profile;struct stat file,dir;} nf_runtime_uplink;
/* Fixed network filename, committed bytes only. Caller owns journal lease.
 * Directory must be root-owned, not group/other writable; network private.
 * No credential bytes leave the scratch buffer. */
int nf_runtime_uplink_read(int dir,nf_runtime_uplink *,char *scratch);
int nf_runtime_uplink_same(const nf_runtime_uplink *,const nf_runtime_uplink *);
const char *nf_runtime_uplink_device(nf_uplink);
/* Read fixed committed firewall, 0600 or 0644, reject unsafe/ambiguous defaults. */
int nf_runtime_offload_read(int dir,char *scratch);
#endif
