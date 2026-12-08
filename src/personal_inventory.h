/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_PERSONAL_INVENTORY_H
#define NF_PERSONAL_INVENTORY_H
#include <stddef.h>
#define NF_PERSONAL_MAX 253
typedef struct {char ip[16],mac[18];} nf_personal_device;
/* Trusted fixed br-lan IPv4 reachable neighbors, management inventory only.
 * 1 = complete bounded observation, 0 = unavailable; outputs unchanged on
 * failure. Not proof of current WiFi association, AP identity, or authorization.
 * No subscriber policy, database, active probes, or configuration changes. */
int nf_personal_inventory(nf_personal_device *out,size_t cap,size_t *count);
#endif
