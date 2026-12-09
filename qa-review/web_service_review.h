/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_WEB_SERVICE_REVIEW_H
#define NF_WEB_SERVICE_REVIEW_H
#include "service_inventory_review.h"
typedef struct {pid_t admin,portal;} nf_web_pids;
/* Exact two dedicated instances and approved argv; not live ownership proof. */
nf_service_inventory_state nf_web_service_parse(const char *data,size_t len,nf_web_pids *out);
#endif
