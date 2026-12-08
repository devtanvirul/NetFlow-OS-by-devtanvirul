#ifndef NF_LABEXEC_H
#define NF_LABEXEC_H
#include <stdio.h>
#include <stddef.h>
/* Laboratory only: enter a fresh network namespace before any tool invocation.
 * No production package or service may link this executor. */
int nf_lab_enter(void);
typedef enum { NF_NFT_CHECK, NF_NFT_APPLY, NF_NFT_COUNTERS } nf_lab_op;
/* Bounded stdin from a complete regular-file batch; output returned only on success. */
int nf_lab_exec(nf_lab_op op,FILE *batch,char *out,size_t cap,unsigned timeout_ms);
#endif
