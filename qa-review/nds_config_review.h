/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_NDS_CONFIG_REVIEW_H
#define NF_NDS_CONFIG_REVIEW_H
#include <stdint.h>
/* Exact private provisioned template and enabled active file, fixed paths,
 * no output or mutation. Sampled file consistency only; does not prove
 * loaded daemon configuration, package integrity or FAS key entropy. */
int nf_nds_config_observe(int64_t end_ms);
#endif
