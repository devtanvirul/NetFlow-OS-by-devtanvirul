#include "auth.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <string.h>
#define ROUNDS 600000
static int valid_user(const char *s){size_t n=strlen(s);if(n<1||n>64)return 0;for(size_t i=0;i<n;i++)if(!((s[i]>='a'&&s[i]<='z')||(s[i]>='A'&&s[i]<='Z')||(s[i]>='0'&&s[i]<='9')||s[i]=='_'||s[i]=='-'))return 0;return 1;}
static int valid_pw(const char *s){size_t n=strlen(s);return n>=12&&n<=128;}
static int derive(const char *pw,const unsigned char salt[16],unsigned char out[32]){return PKCS5_PBKDF2_HMAC(pw,(int)strlen(pw),salt,16,ROUNDS,EVP_sha256(),32,out)==1;}
static int digest(const char *token,unsigned char out[32]){unsigned int n=0;return strlen(token)==64&&EVP_Digest(token,64,out,&n,EVP_sha256(),NULL)&&n==32;}
#define Q(q) do{sqlite3_finalize(s);s=NULL;if(sqlite3_prepare_v2(db,q,-1,&s,NULL)!=SQLITE_OK)goto done;}while(0)
#define T(i,v) do{if(sqlite3_bind_text(s,i,v,-1,SQLITE_TRANSIENT)!=SQLITE_OK)goto done;}while(0)
#define B(i,v,n) do{if(sqlite3_bind_blob(s,i,v,n,SQLITE_TRANSIENT)!=SQLITE_OK)goto done;}while(0)
#define I(i,v) do{if(sqlite3_bind_int64(s,i,v)!=SQLITE_OK)goto done;}while(0)
#define STEP do{if(sqlite3_step(s)!=SQLITE_DONE)goto done;}while(0)
int nf_bootstrap(sqlite3 *db,const char *user,const char *password){
 if(!valid_user(user)||!valid_pw(password))return 400;
 sqlite3_stmt *s=NULL;unsigned char salt[16],hash[32];int status=500;
 Q("SELECT count(*) FROM admin_credentials");if(sqlite3_step(s)!=SQLITE_ROW)goto done;if(sqlite3_column_int(s,0)){status=409;goto done;}
 if(RAND_bytes(salt,16)!=1||!derive(password,salt,hash))goto done;
 Q("INSERT INTO admin_credentials(singleton,username,salt,verifier) VALUES(1,?1,?2,?3)");T(1,user);B(2,salt,16);B(3,hash,32);STEP;
 Q("UPDATE admin_sessions SET revoked=1 WHERE revoked=0");STEP;status=201;
 done:OPENSSL_cleanse(hash,sizeof hash);sqlite3_finalize(s);return status;
}
int nf_login(sqlite3 *db,const char *user,const char *password,int64_t now,char token[65]){
 if(!valid_user(user)||!valid_pw(password))return 401;
 sqlite3_stmt *s=NULL;unsigned char salt[16],expected[32],hash[32],random[32],d[32];int status=500;token[0]=0;
 Q("SELECT username,salt,verifier,failed,retry_at FROM admin_credentials WHERE singleton=1");int rc=sqlite3_step(s);if(rc==SQLITE_DONE){status=401;goto done;}if(rc!=SQLITE_ROW||sqlite3_column_bytes(s,1)!=16||sqlite3_column_bytes(s,2)!=32)goto done;
 int failed=sqlite3_column_int(s,3);int64_t retry=sqlite3_column_int64(s,4);if(retry>now){status=429;goto done;}if(retry)failed=0;
 int same=!strcmp(user,(const char*)sqlite3_column_text(s,0));memcpy(salt,sqlite3_column_blob(s,1),16);memcpy(expected,sqlite3_column_blob(s,2),32);
 if(!derive(password,salt,hash))goto done;
 if(CRYPTO_memcmp(hash,expected,32)||!same){failed++;Q("UPDATE admin_credentials SET failed=?1,retry_at=?2 WHERE singleton=1");I(1,failed);I(2,failed>=5?now+60:0);STEP;status=401;goto done;}
 Q("UPDATE admin_credentials SET failed=0,retry_at=0 WHERE singleton=1");STEP;
 Q("DELETE FROM admin_sessions WHERE expires_at<=?1 OR revoked=1");I(1,now);STEP;
 Q("SELECT count(*) FROM admin_sessions WHERE actor=?1");T(1,user);if(sqlite3_step(s)!=SQLITE_ROW)goto done;if(sqlite3_column_int(s,0)>=8){status=429;goto done;}
 if(RAND_bytes(random,32)!=1)goto done;
 const char hex[]="0123456789abcdef";for(int i=0;i<32;i++){token[i*2]=hex[random[i]>>4];token[i*2+1]=hex[random[i]&15];}token[64]=0;
 if(!digest(token,d))goto done;
 Q("INSERT INTO admin_sessions(digest,actor,role,expires_at) VALUES(?1,?2,'admin',?3)");B(1,d,32);T(2,user);I(3,now+28800);STEP;status=200;
 done:if(status!=200)OPENSSL_cleanse(token,65);OPENSSL_cleanse(hash,32);OPENSSL_cleanse(expected,32);OPENSSL_cleanse(random,32);sqlite3_finalize(s);return status;
}
int nf_logout(sqlite3 *db,const char *token,const char *actor,int all){sqlite3_stmt *s=NULL;unsigned char d[32];int status=500;
 if(!digest(token,d))return 400;
 if(all){Q("UPDATE admin_sessions SET revoked=1 WHERE actor=?1");T(1,actor);}else{Q("UPDATE admin_sessions SET revoked=1 WHERE digest=?1");B(1,d,32);}STEP;status=200;
 done:sqlite3_finalize(s);return status;
}
