/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_NDS_ABSENCE_REVIEW_H
#define NF_NDS_ABSENCE_REVIEW_H
#include <stdint.h>
/* Review-only, root, trusted procfs for current PID namespace. Two bounded
 * inventories reject a surviving pinned executable (including an alias or
 * deleted original pathname). Ambiguous live userspace inventory fails.
 * Not continuous absence, not hidden/modified/copied binary detection.
 * Caller must independently establish process visibility and no respawn. */
int nf_opennds_absence_observe(int64_t end_ms);
int nf_uhttpd_absence_observe(int64_t end_ms);
#endif
