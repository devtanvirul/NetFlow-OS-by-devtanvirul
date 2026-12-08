#ifndef NF_SUPERVISOR_H
#define NF_SUPERVISOR_H
#include <stdint.h>
/* Single-threaded service state; callers supply monotonic milliseconds. */
typedef struct {int64_t next_ms,last_ms;int started,healthy;} nf_supervisor;
typedef int (*nf_operation)(void *ctx);
/* Startup clears all grants; every tick must finish within its supplied budget.
 * The kernel lease remains the independent fallback if a process stalls/dies. */
int nf_supervise(nf_supervisor *s,int64_t now,nf_operation tick,nf_operation clear,void *ctx);
/* Config rollback journal is durable via caller callbacks. Persist pending before
 * applying. On restart always restore pending, even after deadline elapsed. */
typedef struct {int pending;int64_t deadline_ms;} nf_rollback;
typedef int (*nf_journal)(const nf_rollback *state,void *ctx);
int nf_config_begin(nf_rollback *s,int64_t now,int64_t window,nf_operation snapshot,nf_journal persist,nf_operation apply,nf_operation restore,void *ctx);
int nf_config_confirm(nf_rollback *s,int64_t now,int verified,nf_journal persist,nf_operation restore,void *ctx);
int nf_config_recover(nf_rollback *s,nf_journal persist,nf_operation restore,void *ctx);
#endif
