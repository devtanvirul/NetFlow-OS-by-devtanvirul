#include "ledger.h"
#include <stdio.h>
#include <string.h>
#include <inttypes.h>
#define MONEY_MAX INT64_C(1000000000000)
#define BALANCE_MAX INT64_C(100000000000000)
#define HISTORY_MAX 4096
#define HISTORY_QUERY_LIMIT "4097"
static int token(const char *s, size_t min, size_t max) {
 if (!s) return 0;
 size_t n=strlen(s); if(n<min || n>max) return 0;
 for(size_t i=0;i<n;i++) if(!((s[i]>='a'&&s[i]<='z')||(s[i]>='A'&&s[i]<='Z')||
  (s[i]>='0'&&s[i]<='9')||s[i]=='_'||s[i]=='-')) return 0;
 return 1;
}
static int date_text(nf_date d,char s[11]) {
 return nf_date_valid(d) && snprintf(s,11,"%04d-%02d-%02d",d.year,d.month,d.day)==10;
}
static int read_date(sqlite3_stmt *s,int col,nf_date *d) {
 const char *p=(const char*)sqlite3_column_text(s,col); char canon[11];
 return p && strlen(p)==10 && sscanf(p,"%4d-%2d-%2d",&d->year,&d->month,&d->day)==3 &&
  date_text(*d,canon) && strcmp(p,canon)==0;
}
static int cmp(nf_date a,nf_date b) {
 if(a.year!=b.year)return a.year-b.year;
 if(a.month!=b.month)return a.month-b.month;
 return a.day-b.day;
}
static int exec(sqlite3 *db,const char *sql){return sqlite3_exec(db,sql,0,0,0)==SQLITE_OK;}
#define PREP(sql) do { sqlite3_finalize(s);s=NULL;if(sqlite3_prepare_v2(db,sql,-1,&s,NULL)!=SQLITE_OK)goto done; } while(0)
#define I(i,v) do {if(sqlite3_bind_int64(s,i,v)!=SQLITE_OK)goto done;}while(0)
#define T(i,v) do {if(sqlite3_bind_text(s,i,v,-1,SQLITE_TRANSIENT)!=SQLITE_OK)goto done;}while(0)
#define FAIL(code) do {status=code;goto done;}while(0)
static nf_ledger_status apply(sqlite3 *db,const nf_ledger_request *r,const nf_date *expected,nf_ledger_result *out){
 if(!db||!r||!out||r->customer_id<=0||r->recorded_at<0||
 r->amount_minor<0||r->amount_minor>MONEY_MAX||r->months<0||r->months>120||r->undo_id<0||
 r->policy<NF_OVERDUE_UNSET||r->policy>NF_OVERDUE_SKIP||!token(r->key,1,64)||
 !r->method||!token(r->reference,0,64))return NF_LEDGER_INVALID;
 if((r->amount_minor==0 && (*r->method||*r->reference))||
 (r->amount_minor>0 && strcmp(r->method,"cash")&&strcmp(r->method,"bkash"))||
 (!strcmp(r->method,"cash")&&*r->reference)||
 (r->undo_id && (r->months||r->amount_minor||r->policy))||
 (!r->undo_id&&!r->months&&!r->amount_minor)||(!r->months&&r->policy))return NF_LEDGER_INVALID;
 char today[11],before[11],after[11],payload[256],expected_text[11];
 if(!date_text(r->today,today))return NF_LEDGER_INVALID;
 int n=snprintf(payload,sizeof payload,"%"PRId64"|%"PRId64"|%"PRId64"|%d|%d|%s|%s|%s",
 r->customer_id,r->amount_minor,r->undo_id,r->months,r->policy,today,r->method,r->reference);
 if(expected){
  if(!date_text(*expected,expected_text)||r->months!=1||r->amount_minor||r->undo_id||r->policy!=NF_OVERDUE_UNSET)return NF_LEDGER_INVALID;
  n=snprintf(payload,sizeof payload,"defer-v1|%"PRId64"|%s",r->customer_id,expected_text);
 }
 if(n<0||(size_t)n>=sizeof payload)return NF_LEDGER_INVALID;
 int outer=!sqlite3_get_autocommit(db);
 if(!exec(db,"PRAGMA foreign_keys=ON")||!exec(db,outer?"SAVEPOINT nf_ledger":"BEGIN IMMEDIATE"))return NF_LEDGER_DB_ERROR;
 sqlite3_stmt *s=NULL;nf_ledger_status status=NF_LEDGER_DB_ERROR;nf_ledger_result result={0};
 nf_date end={0},next={0},old={0};int anchor=0,extra=0,rc;int64_t fee=0,balance=0,charge=0,receipt=r->amount_minor,last=0;
 const char *kind=r->undo_id?"undo":r->months?"renew":"payment",*method=r->method;char undo_method[6]={0};
 PREP("SELECT payload,id,balance_after,end_after FROM ledger_events WHERE request_key=?1");T(1,r->key);
 rc=sqlite3_step(s);if(rc==SQLITE_ROW){
  const char *stored=(const char*)sqlite3_column_text(s,0);
  if(!stored||strcmp(stored,payload))FAIL(NF_LEDGER_CONFLICT);
  result.id=sqlite3_column_int64(s,1);result.balance_minor=sqlite3_column_int64(s,2);
  if(!read_date(s,3,&result.end))goto done;
  result.replayed=1;status=NF_LEDGER_OK;goto done;
 }if(rc!=SQLITE_DONE)goto done;
 PREP("SELECT kind,fee_minor,anchor_day,cycle_end,extra_days FROM customers WHERE id=?1");I(1,r->customer_id);
 rc=sqlite3_step(s);if(rc==SQLITE_DONE)FAIL(NF_LEDGER_INVALID);if(rc!=SQLITE_ROW)goto done;
 if(strcmp((const char*)sqlite3_column_text(s,0),"monthly")||!read_date(s,3,&end))FAIL(NF_LEDGER_INVALID);
 fee=sqlite3_column_int64(s,1);anchor=sqlite3_column_int(s,2);extra=sqlite3_column_int(s,4);
 if(fee<0||fee>MONEY_MAX||!nf_cycle_advance(end,anchor,1,&next)||!nf_effective_end(end,extra,&old))FAIL(NF_LEDGER_INVALID);
 if(expected){
  if(cmp(end,*expected))FAIL(NF_LEDGER_CONFLICT);
  if(!fee||cmp(next,r->today)<=0)FAIL(NF_LEDGER_POLICY_REQUIRED);
  PREP("SELECT blocked,archived FROM customers WHERE id=?1");I(1,r->customer_id);
  if(sqlite3_step(s)!=SQLITE_ROW)goto done;
  if(sqlite3_column_type(s,0)!=SQLITE_INTEGER||sqlite3_column_type(s,1)!=SQLITE_INTEGER||sqlite3_column_int(s,0)||sqlite3_column_int(s,1))FAIL(NF_LEDGER_INVALID);
  /* A previously deferred cycle cannot be deferred again before its end.
     This conservative guard includes reversed historical deferrals. */
  if(cmp(r->today,end)<0){
   /* Existing customer/id index bounds work under the writer reservation.
      Refuse rather than silently ignore older history. */
   PREP("SELECT count(*),coalesce(max(kind='renew' AND end_after=?2 AND substr(payload,1,9)='defer-v1|'),0) FROM (SELECT kind,end_after,payload FROM ledger_events INDEXED BY ledger_customer WHERE customer_id=?1 ORDER BY id DESC LIMIT " HISTORY_QUERY_LIMIT ")");I(1,r->customer_id);T(2,expected_text);
   if(sqlite3_step(s)!=SQLITE_ROW)goto done;
   if(sqlite3_column_int(s,1))FAIL(NF_LEDGER_CONFLICT);
   if(sqlite3_column_int(s,0)>HISTORY_MAX)goto done;
  }
 }
 PREP("SELECT id,balance_after FROM ledger_events WHERE customer_id=?1 ORDER BY id DESC LIMIT 1");I(1,r->customer_id);
 rc=sqlite3_step(s);if(rc==SQLITE_ROW){last=sqlite3_column_int64(s,0);balance=sqlite3_column_int64(s,1);}else if(rc!=SQLITE_DONE)goto done;
 if(balance < -BALANCE_MAX||balance>BALANCE_MAX)FAIL(NF_LEDGER_INVALID);
 if(r->undo_id){
  if(last!=r->undo_id)FAIL(NF_LEDGER_CONFLICT);
  PREP("SELECT kind,charge_minor,receipt_minor,method,end_before,end_after,balance_before FROM ledger_events WHERE id=?1 AND customer_id=?2");I(1,last);I(2,r->customer_id);
  if(sqlite3_step(s)!=SQLITE_ROW)goto done;
  if(!strcmp((const char*)sqlite3_column_text(s,0),"undo")||!read_date(s,4,&next)||!read_date(s,5,&old)||cmp(old,end))FAIL(NF_LEDGER_CONFLICT);
  charge=sqlite3_column_int64(s,1);receipt=sqlite3_column_int64(s,2);
  if(charge<0||charge>MONEY_MAX*120||receipt<0||receipt>MONEY_MAX||balance-charge+receipt!=sqlite3_column_int64(s,6))FAIL(NF_LEDGER_CONFLICT);
  charge=-charge;receipt=-receipt;
  snprintf(undo_method,sizeof undo_method,"%s",(const char*)sqlite3_column_text(s,3));method=undo_method;
 }else if(r->months){
  nf_date base=end;
  if(cmp(r->today,old)>=0 && cmp(r->today,next)>=0){
   if(r->policy==NF_OVERDUE_UNSET)FAIL(NF_LEDGER_POLICY_REQUIRED);
   if(r->policy==NF_OVERDUE_SKIP){while(cmp(next,r->today)<=0){base=next;if(!nf_cycle_advance(base,anchor,1,&next))FAIL(NF_LEDGER_INVALID);}}
  }
  if(!nf_cycle_advance(base,anchor,r->months,&next))FAIL(NF_LEDGER_INVALID);
  charge=fee*r->months;
 }else next=end;
 int64_t new_balance=balance+charge-receipt;
 if(new_balance < -BALANCE_MAX||new_balance>BALANCE_MAX||!date_text(end,before)||!date_text(next,after)||!nf_effective_end(next,extra,&old))FAIL(NF_LEDGER_INVALID);
 PREP("INSERT INTO ledger_events(customer_id,request_key,payload,kind,recorded_at,charge_minor,receipt_minor,method,transaction_ref,balance_before,balance_after,end_before,end_after,reversal_of) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,NULLIF(?14,0))");
 I(1,r->customer_id);T(2,r->key);T(3,payload);T(4,kind);I(5,r->recorded_at);I(6,charge);I(7,receipt);T(8,method);T(9,r->reference);I(10,balance);I(11,new_balance);T(12,before);T(13,after);I(14,r->undo_id);
 rc=sqlite3_step(s);if((rc&255)==SQLITE_CONSTRAINT)FAIL(NF_LEDGER_CONFLICT);if(rc!=SQLITE_DONE)goto done;
 result.id=sqlite3_last_insert_rowid(db);result.balance_minor=new_balance;result.end=next;
 PREP("UPDATE customers SET cycle_end=?1 WHERE id=?2");T(1,after);I(2,r->customer_id);
 if(sqlite3_step(s)!=SQLITE_DONE||sqlite3_changes(db)!=1)goto done;
 status=NF_LEDGER_OK;
 done:sqlite3_finalize(s);
 if(status==NF_LEDGER_OK){if(!exec(db,outer?"RELEASE nf_ledger":"COMMIT")){exec(db,outer?"ROLLBACK TO nf_ledger; RELEASE nf_ledger":"ROLLBACK");return NF_LEDGER_DB_ERROR;}*out=result;}
 else exec(db,outer?"ROLLBACK TO nf_ledger; RELEASE nf_ledger":"ROLLBACK");
 return status;
}

nf_ledger_status nf_ledger_apply(sqlite3 *db,const nf_ledger_request *r,nf_ledger_result *out){
 return apply(db,r,NULL,out);
}
nf_ledger_status nf_ledger_defer(sqlite3 *db,int64_t customer_id,nf_date expected,nf_date today,int64_t now,const char *key,nf_ledger_result *out){
 nf_ledger_request r={.customer_id=customer_id,.months=1,.today=today,.recorded_at=now,.key=key,.method="",.reference=""};
 return apply(db,&r,&expected,out);
}

/* FIFO across all effective ledger charges (ordinary and deferred).
 * Read a single SQLite statement snapshot; latest unpaid charges form a suffix
 * of the effective charge sequence, including when receipts create credit.
 * Undo is restricted by apply() to the preceding event of this customer. */
nf_ledger_status nf_ledger_deferred_summary(sqlite3 *db,int64_t customer_id,nf_deferred_summary *out){
 if(!db||customer_id<=0||!out)return NF_LEDGER_INVALID;
 sqlite3_stmt *s=NULL;
 nf_deferred_summary result={0};
 nf_ledger_status status=NF_LEDGER_DB_ERROR;
 int rc,rows=0;
 int64_t remaining=0,previous=0,undo=0,undo_charge=0,undo_receipt=0;
 const char *query="SELECT id,kind,charge_minor,receipt_minor,balance_before,balance_after,reversal_of,payload "
 "FROM ledger_events INDEXED BY ledger_customer WHERE customer_id=?1 ORDER BY id DESC LIMIT " HISTORY_QUERY_LIMIT;
 if(sqlite3_prepare_v2(db,query,-1,&s,NULL)!=SQLITE_OK)goto done;
 if(sqlite3_bind_int64(s,1,customer_id)!=SQLITE_OK)goto done;
 while((rc=sqlite3_step(s))==SQLITE_ROW){
  if(++rows>HISTORY_MAX)goto done;
  int64_t id=sqlite3_column_int64(s,0),charge=sqlite3_column_int64(s,2),receipt=sqlite3_column_int64(s,3);
  int64_t before=sqlite3_column_int64(s,4),after=sqlite3_column_int64(s,5),rev=sqlite3_column_int64(s,6);
  const char *kind=(const char*)sqlite3_column_text(s,1),*payload=(const char*)sqlite3_column_text(s,7);
  if(!kind||!payload||id<=0||before < -BALANCE_MAX||before>BALANCE_MAX||after < -BALANCE_MAX||after>BALANCE_MAX||
     charge < -MONEY_MAX*120||charge>MONEY_MAX*120||receipt < -MONEY_MAX||receipt>MONEY_MAX||
     before+charge-receipt!=after)goto done;
  if(rows==1){result.balance_minor=after;remaining=after>0?after:0;}
  else if(previous!=after)goto done;
  previous=before;
  if(undo){
   if(id!=undo||rev||!strcmp(kind,"undo")||charge!=-undo_charge||receipt!=-undo_receipt)goto done;
   undo=0;continue;
  }
  if(!strcmp(kind,"undo")){
   if(rev<=0||rev>=id||charge>0||receipt>0)goto done;
   undo=rev;undo_charge=charge;undo_receipt=receipt;continue;
  }
  if(rev||charge<0||receipt<0||(strcmp(kind,"renew")&&strcmp(kind,"payment")))goto done;
  int64_t unpaid=charge<remaining?charge:remaining;
  remaining-=unpaid;
  if(!strncmp(payload,"defer-v1|",9)){
   if(strcmp(kind,"renew")||receipt||charge<=0)goto done;
   if(unpaid){
    result.unpaid_periods++;
    result.unpaid_minor+=unpaid;
    if(unpaid<charge)result.partial_periods++;
   }
  }
 }
 if(rc!=SQLITE_DONE||undo||remaining||previous)goto done;
 status=NF_LEDGER_OK;*out=result;
 done:sqlite3_finalize(s);return status;
}

nf_ledger_status nf_ledger_grace_quote(sqlite3 *db,int64_t customer_id,nf_date today,nf_grace_quote *out){
 if(!db||customer_id<=0||!out||!nf_date_valid(today)||sqlite3_get_autocommit(db))return NF_LEDGER_INVALID;
 sqlite3_stmt *s=NULL;nf_grace_quote q={0};nf_deferred_summary summary={0};
 nf_ledger_status status=NF_LEDGER_DB_ERROR;int rc,anchor,extra;
 PREP("SELECT kind,fee_minor,anchor_day,cycle_end,extra_days,blocked,archived FROM customers WHERE id=?1");I(1,customer_id);
 rc=sqlite3_step(s);if(rc==SQLITE_DONE)FAIL(NF_LEDGER_INVALID);if(rc!=SQLITE_ROW)goto done;
 const char *kind=(const char*)sqlite3_column_text(s,0);
 if(!kind||strcmp(kind,"monthly")||!read_date(s,3,&q.cycle_end))FAIL(NF_LEDGER_INVALID);
 for(int i=1;i<7;i++)if(i!=3&&sqlite3_column_type(s,i)!=SQLITE_INTEGER)FAIL(NF_LEDGER_INVALID);
 q.monthly_minor=sqlite3_column_int64(s,1);
 if(q.monthly_minor<0||q.monthly_minor>MONEY_MAX||sqlite3_column_int64(s,2)<1||sqlite3_column_int64(s,2)>31||
    sqlite3_column_int64(s,4)<0||sqlite3_column_int64(s,4)>3660||sqlite3_column_int64(s,5)||sqlite3_column_int64(s,6))FAIL(NF_LEDGER_INVALID);
 anchor=sqlite3_column_int(s,2);extra=sqlite3_column_int(s,4);
 if(!nf_effective_end(q.cycle_end,extra,&q.grace_until)||!nf_cycle_advance(q.cycle_end,anchor,1,&q.renewed_end))FAIL(NF_LEDGER_INVALID);
 if(cmp(today,q.cycle_end)<0||cmp(today,q.grace_until)>=0)FAIL(NF_LEDGER_POLICY_REQUIRED);
 /* Ledger updates cycle_end atomically; refuse inconsistent historical state. */
 PREP("SELECT end_after FROM ledger_events WHERE customer_id=?1 ORDER BY id DESC LIMIT 1");I(1,customer_id);
 rc=sqlite3_step(s);if(rc==SQLITE_ROW){nf_date last;if(!read_date(s,0,&last)||cmp(last,q.cycle_end))goto done;}else if(rc!=SQLITE_DONE)goto done;
 sqlite3_finalize(s);s=NULL;
 status=nf_ledger_deferred_summary(db,customer_id,&summary);if(status!=NF_LEDGER_OK)goto done;
 q.posted_balance_minor=summary.balance_minor;q.deferred_minor=summary.unpaid_minor;q.unpaid_deferred_periods=summary.unpaid_periods;
 /* Existing debt is already in posted balance. Deferred debt is a subset,
    never an additional charge. Only the next renewal is not yet posted. */
 int64_t total=q.posted_balance_minor+q.monthly_minor;
 if(total>BALANCE_MAX)FAIL(NF_LEDGER_INVALID);
 q.payable_minor=total>0?total:0;*out=q;
 done:sqlite3_finalize(s);return status;
}
