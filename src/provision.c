/* Offline local provisioning; never a CGI. No default secrets or automatic activation. */
#define _GNU_SOURCE
#include "auth.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <openssl/crypto.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#ifndef NF_STATE_DIR
#define NF_STATE_DIR "/etc/netflow"
#endif
#ifndef NF_INTEGRATION_DIR
#define NF_INTEGRATION_DIR "/usr/share/netflow-candidate/integration"
#endif
#define ID NF_STATE_DIR "/identity"
#define DB NF_STATE_DIR "/netflow.sqlite"
static const char hex[]="0123456789abcdef";
static int private_dir(int fd){
 struct stat s;return fd>=0&&!fstat(fd,&s)&&S_ISDIR(s.st_mode)&&s.st_uid==geteuid()&&(s.st_mode&0777)==0700;
}
static int private_file(int fd,off_t max){
 struct stat s;return fd>=0&&!fstat(fd,&s)&&S_ISREG(s.st_mode)&&s.st_uid==geteuid()&&(s.st_mode&0777)==0600&&s.st_nlink==1&&s.st_size>0&&(!max||s.st_size<=max);
}
static int file_ok(int fd){return private_file(fd,16384);}
static FILE *read_file(int dir,const char *name){
 int fd=openat(dir,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
 if(!file_ok(fd)){if(fd>=0)close(fd);return NULL;}
 FILE *f=fdopen(fd,"rb");if(!f)close(fd);return f;
}
static FILE *new_file(int dir,const char *name){
 int fd=openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
 if(fd<0)return NULL;
 FILE *f=fdopen(fd,"wb");if(!f)close(fd);return f;
}
static int finish(FILE *f,int ok){
 if(!f)return 0;
 if(fflush(f)||fsync(fileno(f)))ok=0;
 if(fclose(f))ok=0;
 return ok;
}
static int extension(X509 *x,int nid,const char *value){
 X509V3_CTX ctx;X509V3_set_ctx(&ctx,x,x,NULL,NULL,0);
 X509_EXTENSION *ex=X509V3_EXT_conf_nid(NULL,&ctx,nid,(char *)value);
 int ok=ex&&X509_add_ext(x,ex,-1);X509_EXTENSION_free(ex);return ok;
}
static int random_hex(char out[65]){
 unsigned char b[32];int ok=RAND_bytes(b,sizeof b)==1;
 if(ok){for(size_t i=0;i<sizeof b;i++){out[i*2]=hex[b[i]>>4];out[i*2+1]=hex[b[i]&15];}out[64]=0;}
 OPENSSL_cleanse(b,sizeof b);return ok;
}
static int validate_identity(int dir,int show){
 if(!private_dir(dir))return 0;
 FILE *f=read_file(dir,"admin.key");EVP_PKEY *p=f?d2i_PrivateKey_fp(f,NULL):NULL;if(f)fclose(f);
 f=read_file(dir,"admin.crt");X509 *x=f?d2i_X509_fp(f,NULL):NULL;if(f)fclose(f);
 char fas[66]={0};f=read_file(dir,"fas.key");
 size_t n=f?fread(fas,1,sizeof fas,f):0;if(f)fclose(f);
 int ok=p&&x&&n==65&&fas[64]=='\n'&&strspn(fas,hex)==64&&
 X509_check_private_key(x,p)==1&&X509_verify(x,p)==1&&
 X509_check_ip_asc(x,"192.168.1.1",0)==1&&
 X509_cmp_current_time(X509_get0_notBefore(x))<0&&X509_cmp_current_time(X509_get0_notAfter(x))>0;
 if(ok&&show){
  unsigned char digest[EVP_MAX_MD_SIZE];unsigned int len=0;
  ok=X509_digest(x,EVP_sha256(),digest,&len)==1&&len==32;
  if(ok){fputs("Admin certificate SHA-256: ",stdout);for(unsigned i=0;i<len;i++)printf("%s%02X",i?":":"",digest[i]);putchar('\n');}
 }
 OPENSSL_cleanse(fas,sizeof fas);EVP_PKEY_free(p);X509_free(x);return ok;
}
static int identity(int state,int create,int show){
 int dir=openat(state,"identity",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(dir>=0){int ok=validate_identity(dir,show)&&!fsync(state);close(dir);return ok;}
 if(errno!=ENOENT||!create||time(NULL)<1735689600)return 0;
 char tmp[]=NF_STATE_DIR "/.identity-XXXXXX";if(!mkdtemp(tmp))return 0;
 dir=open(tmp,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 EVP_PKEY *p=NULL;X509 *x=NULL;unsigned char serial[16];char fas[65]={0};int ok=0;
 if(!private_dir(dir))goto done;
 p=EVP_PKEY_Q_keygen(NULL,NULL,"EC","prime256v1");x=X509_new();
 if(!p||!x||RAND_bytes(serial,sizeof serial)!=1||!random_hex(fas))goto done;
 serial[0]=(serial[0]&0x7f)|1;
 BIGNUM *bn=BN_bin2bn(serial,sizeof serial,NULL);
 ASN1_INTEGER *si=bn?BN_to_ASN1_INTEGER(bn,NULL):NULL;BN_free(bn);
 if(!si)goto done;
 int ser=X509_set_serialNumber(x,si);ASN1_INTEGER_free(si);
 X509_NAME *name=X509_get_subject_name(x);
 if(!ser||!X509_set_version(x,2)||!name||
 !X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,(const unsigned char *)"NetFlow Local Admin",-1,-1,0)||
 !X509_set_issuer_name(x,name)||!X509_set_pubkey(x,p)||
 !X509_gmtime_adj(X509_getm_notBefore(x),-300)||!X509_gmtime_adj(X509_getm_notAfter(x),31536000L)||
 !extension(x,NID_subject_alt_name,"IP:192.168.1.1")||
 !extension(x,NID_basic_constraints,"critical,CA:FALSE")||
 !extension(x,NID_key_usage,"critical,digitalSignature")||
 !extension(x,NID_ext_key_usage,"serverAuth")||!X509_sign(x,p,EVP_sha256()))goto done;
 FILE *f=new_file(dir,"admin.key");if(!f||!finish(f,i2d_PrivateKey_fp(f,p)))goto done;
 f=new_file(dir,"admin.crt");if(!f||!finish(f,i2d_X509_fp(f,x)))goto done;
 f=new_file(dir,"fas.key");if(!f||!finish(f,fprintf(f,"%s\n",fas)==65))goto done;
 if(!validate_identity(dir,0)||fsync(dir))goto done;
 if(syscall(SYS_renameat2,AT_FDCWD,tmp,AT_FDCWD,ID,1U))goto done;
 ok=!fsync(state)&&validate_identity(dir,show);
 if(dir>=0)close(dir);
 OPENSSL_cleanse(fas,sizeof fas);EVP_PKEY_free(p);X509_free(x);return ok;
done:
 if(dir>=0){unlinkat(dir,"admin.key",0);unlinkat(dir,"admin.crt",0);unlinkat(dir,"fas.key",0);close(dir);}
 rmdir(tmp);OPENSSL_cleanse(fas,sizeof fas);EVP_PKEY_free(p);X509_free(x);return 0;
}
/* Render a private disabled UCI candidate. Never writes /etc/config/opennds. */
static int stage_nds(int state,int create){
 if(!identity(state,0,0))return 0;
 int dir=openat(state,"identity",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(!private_dir(dir)){if(dir>=0)close(dir);return 0;}
 char key[66]={0},config[4096]={0},prior[4096]={0};int ok=0;
 FILE *f=read_file(dir,"fas.key");size_t n=f?fread(key,1,sizeof key,f):0;if(f)fclose(f);
 if(n!=65||key[64]!='\n'||strspn(key,hex)!=64)goto done;
 key[64]=0;
 int fd=open(NF_INTEGRATION_DIR "/opennds-netflow.config",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
 struct stat st;
 if(fd<0)goto done;
 if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<=0||st.st_size>3000){close(fd);goto done;}
 f=fdopen(fd,"r");if(!f){close(fd);goto done;}
 n=fread(config,1,3001,f);int valid=!ferror(f)&&feof(f)&&n==(size_t)st.st_size&&!memchr(config,0,n);fclose(f);
 if(!valid||!n||config[n-1]!='\n'||!strstr(config,"option enabled '0'\n")||
 strstr(config,"option enabled '1'")||strstr(config,"option faskey"))goto done;
 int add=snprintf(config+n,sizeof config-n,"    option faskey '%s'\n",key);
 if(add<0||(size_t)add>=sizeof config-n)goto done;
 n+=(size_t)add;
 fd=openat(state,"opennds.disabled",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
 if(fd>=0){
  if(!file_ok(fd)){close(fd);goto done;}
  f=fdopen(fd,"r");if(!f){close(fd);goto done;}
  size_t old=fread(prior,1,sizeof prior,f);int same=!ferror(f)&&feof(f)&&old==n&&!memcmp(prior,config,n);fclose(f);
  ok=same&&!fsync(state);goto done;
 }
 if(errno!=ENOENT||!create)goto done;
 char tmp[]=NF_STATE_DIR "/.nds-XXXXXX";
 fd=mkstemp(tmp);if(fd<0)goto done;
 f=fdopen(fd,"w");if(!f){close(fd);unlink(tmp);goto done;}
 if(!finish(f,fwrite(config,1,n,f)==n)||syscall(SYS_renameat2,AT_FDCWD,tmp,AT_FDCWD,NF_STATE_DIR "/opennds.disabled",1U)){
  unlink(tmp);goto done;
 }
 ok=!fsync(state);
done:
 close(dir);OPENSSL_cleanse(key,sizeof key);OPENSSL_cleanse(config,sizeof config);OPENSSL_cleanse(prior,sizeof prior);return ok;
}
static int credential_count(sqlite3 *db){
 sqlite3_stmt *s=NULL;int n=-1;
 if(sqlite3_prepare_v2(db,"SELECT count(*) FROM admin_credentials",-1,&s,NULL)==SQLITE_OK&&sqlite3_step(s)==SQLITE_ROW)n=sqlite3_column_int(s,0);
 sqlite3_finalize(s);return n;
}
static int read_password(char pw[130],const char *prompt){
 fputs(prompt,stderr);fflush(stderr);
 if(!fgets(pw,130,stdin))return 0;
 size_t n=strlen(pw);if(!n||pw[n-1]!='\n')return 0;
 pw[--n]=0;
 for(size_t i=0;i<n;i++)if((unsigned char)pw[i]<32||(unsigned char)pw[i]==127)return 0;
 return n>=12&&n<=128;
}
static volatile sig_atomic_t interrupted;
static void on_interrupt(int signo){(void)signo;interrupted=1;}
static int admin(sqlite3 *db,const char *user){
 if(credential_count(db)!=0||!isatty(STDIN_FILENO)||!isatty(STDERR_FILENO))return 0;
 struct termios old,t;char a[130]={0},b[130]={0};int ok=0;
 if(tcgetattr(STDIN_FILENO,&old))return 0;
 struct sigaction action={0},previous[4];const int signals[]={SIGINT,SIGTERM,SIGHUP,SIGQUIT};
 action.sa_handler=on_interrupt;sigemptyset(&action.sa_mask);
 size_t installed=0;interrupted=0;
 for(;installed<4;installed++)if(sigaction(signals[installed],&action,&previous[installed]))break;
 if(installed!=4){while(installed){installed--;sigaction(signals[installed],&previous[installed],NULL);}return 0;}
 t=old;t.c_lflag&=(tcflag_t)~ECHO;
 t.c_cc[VSUSP]=_POSIX_VDISABLE;
 if(tcsetattr(STDIN_FILENO,TCSAFLUSH,&t)){while(installed){installed--;sigaction(signals[installed],&previous[installed],NULL);}return 0;}
 int read_ok=read_password(a,"New password (12-128 characters): ");
 fputc('\n',stderr);
 if(read_ok&&!interrupted)read_ok=read_password(b,"Repeat password: ");
 fputc('\n',stderr);
 int restored=tcsetattr(STDIN_FILENO,TCSANOW,&old)==0;
 while(installed){installed--;sigaction(signals[installed],&previous[installed],NULL);}
 if(read_ok&&!interrupted&&restored&&!strcmp(a,b)&&sqlite3_exec(db,"BEGIN IMMEDIATE",NULL,NULL,NULL)==SQLITE_OK){
  if(nf_bootstrap(db,user,a)==201&&sqlite3_exec(db,"COMMIT",NULL,NULL,NULL)==SQLITE_OK)ok=1;
  else sqlite3_exec(db,"ROLLBACK",NULL,NULL,NULL);
 }
 OPENSSL_cleanse(a,sizeof a);OPENSSL_cleanse(b,sizeof b);return ok;
}
int main(int argc,char **argv){
#ifndef NF_HOST_TEST
 if(geteuid()!=0)return 1;
#endif
 if(argc<2||argc>3)return 2;
 umask(077);
 int state=open(NF_STATE_DIR,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(!private_dir(state)||flock(state,LOCK_EX)){if(state>=0)close(state);return 1;}
 int ok=0;
 if(argc==2&&!strcmp(argv[1],"--identity"))ok=identity(state,1,1);
 else if(argc==2&&!strcmp(argv[1],"--check"))ok=identity(state,0,0);
 else if(argc==2&&!strcmp(argv[1],"--fingerprint"))ok=identity(state,0,1);
 else if(argc==2&&!strcmp(argv[1],"--stage-nds"))ok=stage_nds(state,1);
 else if(argc==2&&!strcmp(argv[1],"--check-nds"))ok=stage_nds(state,0);
 else if((argc==3&&!strcmp(argv[1],"--admin"))||(argc==2&&!strcmp(argv[1],"--ready"))){
  sqlite3 *db=NULL;int fd=openat(state,"netflow.sqlite",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
  int safe=private_file(fd,0);if(fd>=0)close(fd);
  if(safe&&identity(state,0,0)&&sqlite3_open_v2(DB,&db,SQLITE_OPEN_READWRITE|SQLITE_OPEN_NOFOLLOW,NULL)==SQLITE_OK){
   sqlite3_busy_timeout(db,2000);
   ok=argc==3?admin(db,argv[2]):credential_count(db)==1;
  }
  if(db)sqlite3_close(db);
 }
 close(state);if(!ok)fputs("NetFlow provisioning refused; check local state, clock and credentials.\n",stderr);return ok?0:1;
}
