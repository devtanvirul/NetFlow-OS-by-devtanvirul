#ifndef NF_SERVICE_LOOP_H
#define NF_SERVICE_LOOP_H
#include "supervisor.h"
/* Foreground loop for a future procd-managed process. No kernel or UCI access.
 * All callbacks must be bounded; actual independent fail-closed is kernel TTL. */
typedef struct {nf_operation tick,clear;int64_t (*clock_ms)(void *);int (*wait_ms)(unsigned,void *);int (*stopping)(void *);void *ctx;} nf_service_ops;
int nf_service_run(const nf_service_ops *ops);
#endif
