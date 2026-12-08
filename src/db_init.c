/* Fresh database only. Never replaces or upgrades an existing database. */
#define _GNU_SOURCE
#include <sqlite3.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef NF_STATE_DIR
#define NF_STATE_DIR "/etc/netflow"
#endif
#ifndef NF_SCHEMA_DIR
#define NF_SCHEMA_DIR "/usr/share/netflow-candidate/db"
#endif
#define DB NF_STATE_DIR "/netflow.sqlite"
static const char *const migrations[]={
 "001_initial.sql","002_ledger.sql","003_admin.sql","004_auth.sql",
 "005_usage.sql","006_accounting_settings.sql","007_business_settings.sql","008_setup_audit_index.sql",
 "009_setup_generation_index.sql","010_portal_settings.sql"
};
static int sql(sqlite3 *d,const char *s){return sqlite3_exec(d,s,NULL,NULL,NULL)==SQLITE_OK;}
static int scalar(sqlite3 *d,const char *q,int expected){
 sqlite3_stmt *s=NULL;
 int ok=sqlite3_prepare_v2(d,q,-1,&s,NULL)==SQLITE_OK &&
 sqlite3_step(s)==SQLITE_ROW && sqlite3_column_int(s,0)==expected &&
 sqlite3_step(s)==SQLITE_DONE;
 sqlite3_finalize(s);return ok;
}
static int validate(sqlite3 *d){
 return scalar(d,"PRAGMA user_version",5) &&
 scalar(d,"SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('customers','devices','payments','usage_buckets','ledger_events','admin_sessions','admin_audit','admin_credentials','usage_checkpoints','accounting_settings')",10) &&
 scalar(d,"SELECT count(*) FROM accounting_settings WHERE singleton=1 AND collection_seconds IN (5,10,15,30,60) AND checkpoint_seconds IN (30,60,120,300) AND checkpoint_seconds>=collection_seconds",1);
}
static int existing(void){
 struct stat st;sqlite3 *d=NULL;
 if(lstat(DB,&st)||!S_ISREG(st.st_mode)||st.st_uid!=geteuid()||(st.st_mode&0777)!=0600||st.st_nlink!=1)return 0;
 int ok=sqlite3_open_v2(DB,&d,SQLITE_OPEN_READONLY|SQLITE_OPEN_NOFOLLOW,NULL)==SQLITE_OK &&
 sql(d,"PRAGMA query_only=ON") && validate(d);
 if(d)sqlite3_close(d);
 return ok;
}
static int migrate(sqlite3 *d,const char *name){
 char path[sizeof(NF_SCHEMA_DIR)+64],buf[16385];
 int n=snprintf(path,sizeof path,"%s/%s",NF_SCHEMA_DIR,name);
 if(n<0||(size_t)n>=sizeof path)return 0;
 int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)return 0;
 struct stat st;
 if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<=0||st.st_size>= (off_t)sizeof buf){close(fd);return 0;}
 FILE *f=fdopen(fd,"r");if(!f){close(fd);return 0;}
 size_t count=fread(buf,1,sizeof buf-1,f);
 int ok=!ferror(f)&&feof(f)&&count==(size_t)st.st_size&&!memchr(buf,0,count);
 fclose(f);buf[count]=0;
 return ok&&sql(d,buf)&&sqlite3_get_autocommit(d);
}
int main(void){
#ifndef NF_HOST_TEST
 if(geteuid()!=0)return 1;
#endif
 umask(077);
 if(mkdir(NF_STATE_DIR,0700)&&errno!=EEXIST)return 1;
 int dir=open(NF_STATE_DIR,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 struct stat st;
 if(dir<0)return 1;
 if(fstat(dir,&st)||st.st_uid!=geteuid()||(st.st_mode&0777)!=0700||flock(dir,LOCK_EX)){close(dir);return 1;}
 int ok=0,fd=-1;sqlite3 *d=NULL;
 char tmp[]=NF_STATE_DIR "/.init-XXXXXX";
 if(lstat(DB,&st)==0){ok=existing()&&fsync(dir)==0;goto done;}
 if(errno!=ENOENT)goto done;
 fd=mkstemp(tmp);if(fd<0)goto done;
 if(close(fd)){fd=-1;goto cleanup;}fd=-1;
 if(sqlite3_open_v2(tmp,&d,SQLITE_OPEN_READWRITE|SQLITE_OPEN_NOFOLLOW,NULL)!=SQLITE_OK ||
 !sql(d,"PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON"))goto cleanup;
 for(size_t i=0;i<sizeof migrations/sizeof migrations[0];i++)if(!migrate(d,migrations[i]))goto cleanup;
 if(!validate(d)||!scalar(d,"SELECT count(*) FROM customers",0)||
 !scalar(d,"SELECT count(*) FROM admin_credentials",0)||
 !scalar(d,"SELECT count(*) FROM pragma_foreign_key_check",0)||
 !scalar(d,"SELECT count(*) FROM pragma_quick_check WHERE quick_check='ok'",1))goto cleanup;
 if(sqlite3_close(d)!=SQLITE_OK)goto cleanup;
 d=NULL;
 fd=open(tmp,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0||fsync(fd))goto cleanup;
 close(fd);fd=-1;
 /* Linux renameat2 RENAME_NOREPLACE (1): no two-link crash window.
  * Unsupported filesystems/kernels fail closed, without a fallback overwrite. */
 if(syscall(SYS_renameat2,AT_FDCWD,tmp,AT_FDCWD,DB,1U))goto cleanup;
 ok=fsync(dir)==0;
 goto done;
cleanup:
 if(d)sqlite3_close(d);
 if(fd>=0)close(fd);
 unlink(tmp);
done:
 close(dir);
 if(!ok)fputs("netflow: database initialization/validation refused\n",stderr);
 return ok?0:1;
}
