/* Local privileged provisioning helper, not a CGI executable. */
#include "auth.h"
#include <openssl/crypto.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#ifndef NF_DB_PATH
#define NF_DB_PATH "/etc/netflow/netflow.sqlite"
#endif
int main(int argc,char **argv){
 if(argc!=2||geteuid()!=0)return 2;
 char pw[130];if(!fgets(pw,sizeof pw,stdin))return 2;size_t n=strlen(pw);if(!n||pw[n-1]!='\n'){OPENSSL_cleanse(pw,sizeof pw);return 2;}pw[n-1]=0;
 sqlite3 *db=NULL;int rc=1;
 if(sqlite3_open_v2(NF_DB_PATH,&db,SQLITE_OPEN_READWRITE,NULL)==SQLITE_OK&&sqlite3_exec(db,"BEGIN IMMEDIATE",0,0,0)==SQLITE_OK){int s=nf_bootstrap(db,argv[1],pw);if(s==201&&sqlite3_exec(db,"COMMIT",0,0,0)==SQLITE_OK)rc=0;else sqlite3_exec(db,"ROLLBACK",0,0,0);}
 OPENSSL_cleanse(pw,sizeof pw);if(db)sqlite3_close(db);return rc;
}
