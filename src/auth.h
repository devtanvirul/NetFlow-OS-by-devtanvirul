#ifndef NETFLOW_AUTH_H
#define NETFLOW_AUTH_H
#include <sqlite3.h>
#include <stdint.h>
/* All functions require the caller's transaction. Return HTTP-like status. */
int nf_bootstrap(sqlite3 *db,const char *user,const char *password);
int nf_login(sqlite3 *db,const char *user,const char *password,int64_t now,char token[65]);
int nf_logout(sqlite3 *db,const char *token,const char *actor,int all);
#endif
