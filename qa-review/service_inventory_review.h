/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef NF_SERVICE_INVENTORY_REVIEW_H
#define NF_SERVICE_INVENTORY_REVIEW_H
#include <stddef.h>
#include <sys/types.h>
/* Review-only parser for successful, bounded, trusted ubus service list
 * filtered by exact service name. Not a command executor. Unregistered
 * does not mean daemon absent; a stopped or ambiguous registration is
 * unqualified. Running PID must still pass independent identity checks.
 * No command strings, secrets or JSON output leave this parser. */
typedef enum {
 NF_SERVICE_UNKNOWN=0,NF_SERVICE_UNREGISTERED=1,NF_SERVICE_RUNNING=2
} nf_service_inventory_state;
typedef enum { NF_SERVICE_DNSMASQ=1,NF_SERVICE_OPENNDS=2 } nf_service_name;
nf_service_inventory_state nf_service_inventory_parse(nf_service_name service,const char *text,size_t len,pid_t *pid);
#endif
