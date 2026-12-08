#include "network.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int nf_mac_normalize(const char *s,char out[18]){
 if(!s||!out||strlen(s)!=17)return 0;
 char b[18];unsigned first=0,nonzero=0;
 for(int i=0;i<17;i++){unsigned char c=s[i];if(i%3==2){if(c!=':')return 0;b[i]=':';continue;}
  if(c>='A'&&c<='F')c=(unsigned char)(c+32);
  if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return 0;
  unsigned n=c<='9'?c-'0':c-'a'+10;nonzero|=n;if(i<2)first=first*16+n;b[i]=(char)c;
 }b[17]=0;if(!nonzero||(first&1))return 0;memcpy(out,b,18);return 1;
}
/* Local civil time: fixed Dhaka UTC+6, same convention as v0.6 API. */
static int clock_date(int64_t now,nf_date *today,int *seconds_left){
 if(now<1577836800||now>253402214399LL)return 0;
 int64_t shifted=now+21600;time_t t=(time_t)shifted;if((int64_t)t!=shifted)return 0;
 struct tm *d=gmtime(&t);if(!d)return 0;
 *today=(nf_date){d->tm_year+1900,d->tm_mon+1,d->tm_mday};
 *seconds_left=86400-(d->tm_hour*3600+d->tm_min*60+d->tm_sec);return nf_date_valid(*today);
}
static int parse_date(const char *p,nf_date *d){char b[11];return p&&strlen(p)==10&&sscanf(p,"%4d-%2d-%2d",&d->year,&d->month,&d->day)==3&&nf_date_valid(*d)&&snprintf(b,11,"%04d-%02d-%02d",d->year,d->month,d->day)==10&&!strcmp(b,p);}
static int exec(sqlite3 *db,const char *q){return sqlite3_exec(db,q,0,0,0)==SQLITE_OK;}
static const char *rows="SELECT d.mac,d.state,c.id,c.kind,c.cycle_end,c.extra_days,c.blocked,c.archived,c.down_kbps,c.up_kbps FROM devices d LEFT JOIN customers c ON c.id=d.customer_id";
static nf_net_state classify(sqlite3_stmt *s,nf_date today,nf_grant *g){
 const char *mac=(const char*)sqlite3_column_text(s,0),*state=(const char*)sqlite3_column_text(s,1);
 if(!nf_mac_normalize(mac,g->mac)||strcmp(mac,g->mac)||!state)return NF_NET_ERROR;
 if(!strcmp(state,"blocked"))return NF_NET_BLOCKED;
 if(!strcmp(state,"pending"))return NF_NET_PENDING;
 if(strcmp(state,"approved")||sqlite3_column_type(s,2)!=SQLITE_INTEGER)return NF_NET_ERROR;
 g->customer_id=sqlite3_column_int64(s,2);
 for(int i=5;i<10;i++)if(sqlite3_column_type(s,i)!=SQLITE_INTEGER)return NF_NET_ERROR;
 int64_t extra=sqlite3_column_int64(s,5),blocked=sqlite3_column_int64(s,6),archived=sqlite3_column_int64(s,7),down=sqlite3_column_int64(s,8),up=sqlite3_column_int64(s,9);
 if(g->customer_id<=0||extra<0||extra>3660||blocked<0||blocked>1||archived<0||archived>1||down<0||down>10000000||up<0||up>10000000)return NF_NET_ERROR;
 if(blocked||archived)return NF_NET_BLOCKED;
 const char *kind=(const char*)sqlite3_column_text(s,3);if(!kind)return NF_NET_ERROR;
 int free_user=!strcmp(kind,"free");nf_date end={0};
 if(free_user){if(sqlite3_column_type(s,4)!=SQLITE_NULL)return NF_NET_ERROR;}
 else if(strcmp(kind,"monthly")||!parse_date((const char*)sqlite3_column_text(s,4),&end))return NF_NET_ERROR;
 g->down_kbps=(int)down;g->up_kbps=(int)up;
 nf_access access=nf_access_state(NF_DEVICE_APPROVED,0,free_user,today,end,(int)extra);
 return access==NF_FREE?NF_NET_FREE:access==NF_ACTIVE?NF_NET_ACTIVE:access==NF_EXPIRED?NF_NET_EXPIRED:NF_NET_ERROR;
}
static int begin(sqlite3 *db,int write){
 if(!db||!sqlite3_get_autocommit(db)||!exec(db,"PRAGMA foreign_keys=ON")||!exec(db,write?"BEGIN IMMEDIATE":"BEGIN"))return 0;
 sqlite3_stmt *s=NULL;int ok=sqlite3_prepare_v2(db,"PRAGMA user_version",-1,&s,0)==SQLITE_OK&&sqlite3_step(s)==SQLITE_ROW&&sqlite3_column_int(s,0)==5;
 sqlite3_finalize(s);if(!ok)exec(db,"ROLLBACK");return ok;
}
nf_net_state nf_portal_observed(sqlite3 *db,nf_resolver resolver,void *ctx,const char *peer,int request,int64_t now,nf_date *grace_until,char observed_mac[18]){
 if(observed_mac)observed_mac[0]=0;
 nf_date grace={0};if(grace_until)*grace_until=grace;
 nf_date today;int left;char observed[18]={0},mac[18],q[384];
 if(!resolver||!peer||(request!=0&&request!=1)||!clock_date(now,&today,&left))return NF_NET_ERROR;
 int found=resolver(peer,observed,ctx);if(found!=1)return found==0?NF_NET_UNKNOWN:NF_NET_ERROR;
 if(!memchr(observed,0,sizeof observed)||!nf_mac_normalize(observed,mac))return NF_NET_ERROR;
 if(!begin(db,request))return NF_NET_ERROR;
 sqlite3_stmt *s=NULL;nf_grant g={0};nf_net_state result=NF_NET_ERROR;
 snprintf(q,sizeof q,"%s WHERE d.mac=?1",rows);
 if(sqlite3_prepare_v2(db,q,-1,&s,0)!=SQLITE_OK||sqlite3_bind_text(s,1,mac,-1,SQLITE_TRANSIENT)!=SQLITE_OK)goto done;
 int rc=sqlite3_step(s);if(rc==SQLITE_ROW){
  result=classify(s,today,&g);
  if(result==NF_NET_ACTIVE&&grace_until){
   nf_date end;int extra=sqlite3_column_int(s,5);
   if(extra>0&&parse_date((const char*)sqlite3_column_text(s,4),&end)&&nf_access_state(NF_DEVICE_APPROVED,0,0,today,end,0)==NF_EXPIRED)
    (void)nf_effective_end(end,extra,&grace);
  }
  goto done;
 }if(rc!=SQLITE_DONE)goto done;
 /* U/L bit is a heuristic, not proof of physical identity. Preserve existing records. */
 if(strchr("26ae",mac[1])){result=NF_NET_RANDOM_MAC;goto done;}
 result=NF_NET_UNKNOWN;if(!request)goto done;
 sqlite3_finalize(s);s=NULL;result=NF_NET_ERROR;
 if(sqlite3_prepare_v2(db,"INSERT INTO devices(mac,state) SELECT ?1,'pending' WHERE (SELECT count(*) FROM devices WHERE state='pending')<1024",-1,&s,0)!=SQLITE_OK||sqlite3_bind_text(s,1,mac,-1,SQLITE_TRANSIENT)!=SQLITE_OK||sqlite3_step(s)!=SQLITE_DONE)goto done;
 result=sqlite3_changes(db)==1?NF_NET_PENDING:NF_NET_UNKNOWN;
 done:sqlite3_finalize(s);if(result!=NF_NET_ERROR&&exec(db,"COMMIT")){if(grace_until)*grace_until=grace;if(observed_mac&&result==NF_NET_UNKNOWN)memcpy(observed_mac,mac,18);return result;}exec(db,"ROLLBACK");return NF_NET_ERROR;
}
nf_net_state nf_portal_info(sqlite3 *db,nf_resolver resolver,void *ctx,const char *peer,int request,int64_t now,nf_date *grace_until){
 return nf_portal_observed(db,resolver,ctx,peer,request,now,grace_until,NULL);
}
nf_net_state nf_portal(sqlite3 *db,nf_resolver resolver,void *ctx,const char *peer,int request,int64_t now){
 return nf_portal_info(db,resolver,ctx,peer,request,now,NULL);
}
int nf_reconcile(sqlite3 *db,int64_t now,nf_replace replace,void *ctx){
 if(!replace)return 0;
 nf_date today;int left;size_t n=0;int ok=0,tx=0;sqlite3_stmt *s=NULL;nf_grant *grants=NULL;char q[384];
 if(!clock_date(now,&today,&left)||!begin(db,0))goto done;
 tx=1;grants=calloc(NF_MAX_GRANTS,sizeof *grants);if(!grants)goto done;
 snprintf(q,sizeof q,"%s WHERE d.state='approved' ORDER BY d.mac",rows);
 if(sqlite3_prepare_v2(db,q,-1,&s,0)!=SQLITE_OK)goto done;
 int rc;while((rc=sqlite3_step(s))==SQLITE_ROW){nf_grant g={0};nf_net_state state=classify(s,today,&g);
  if(state==NF_NET_ERROR)goto done;
  if(state!=NF_NET_FREE&&state!=NF_NET_ACTIVE)continue;
  if(n==NF_MAX_GRANTS)goto done;
  g.lease_seconds=left<NF_LEASE_SECONDS?left:NF_LEASE_SECONDS;grants[n++]=g;
 }
 if(rc!=SQLITE_DONE)goto done;
 sqlite3_finalize(s);s=NULL;if(!exec(db,"COMMIT"))goto done;tx=0;
 ok=replace(grants,n,ctx)==1;
 done:sqlite3_finalize(s);if(tx)exec(db,"ROLLBACK");if(!ok)replace(NULL,0,ctx);free(grants);return ok;
}
