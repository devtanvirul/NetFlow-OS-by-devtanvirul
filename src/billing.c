#include "billing.h"

static int days_in_month(int y, int m) {
    static const int days[] = {31,28,31,30,31,30,31,31,30,31,30,31};
    return days[m-1] + (m==2 && y%4==0 && (y%100!=0 || y%400==0));
}
int nf_date_valid(nf_date d) {
    return d.year>=1970 && d.year<=9999 && d.month>=1 && d.month<=12 &&
           d.day>=1 && d.day<=days_in_month(d.year,d.month);
}
static int compare(nf_date a, nf_date b) {
    if (a.year!=b.year) return a.year-b.year;
    if (a.month!=b.month) return a.month-b.month;
    return a.day-b.day;
}
static int clamp_day(int y, int m, int anchor) {
    int max=days_in_month(y,m);
    return anchor<max ? anchor : max;
}
int nf_cycle_advance(nf_date end, int anchor, int months, nf_date *out) {
    if (!out || !nf_date_valid(end) || anchor<1 || anchor>31 ||
        months<1 || months>1200 || end.day!=clamp_day(end.year,end.month,anchor)) return 0;
    int index=end.year*12+end.month-1+months;
    nf_date next={index/12,index%12+1,1};
    if (next.year>9999) return 0;
    next.day=clamp_day(next.year,next.month,anchor);
    *out=next;
    return 1;
}
int nf_effective_end(nf_date end, int extra_days, nf_date *out) {
    if (!out || !nf_date_valid(end) || extra_days<0 || extra_days>3660) return 0;
    while (extra_days>0) {
        int remaining=days_in_month(end.year,end.month)-end.day;
        if (extra_days<=remaining) { end.day+=extra_days; break; }
        extra_days-=remaining+1;
        end.day=1;
        if (++end.month==13) { end.month=1; if (++end.year>9999) return 0; }
    }
    *out=end;
    return 1;
}
nf_access nf_access_state(nf_device device, int customer_blocked, int is_free,
                          nf_date today, nf_date end, int extra_days) {
    if (device<NF_DEVICE_PENDING || device>NF_DEVICE_BLOCKED ||
        (customer_blocked!=0 && customer_blocked!=1) || (is_free!=0 && is_free!=1)) return NF_INVALID;
    if (device==NF_DEVICE_BLOCKED || customer_blocked) return NF_BLOCKED;
    if (device==NF_DEVICE_PENDING) return NF_PENDING;
    if (is_free) return extra_days==0 && end.year==0 && end.month==0 && end.day==0 ? NF_FREE : NF_INVALID;
    nf_date effective;
    if (!nf_date_valid(today) || !nf_effective_end(end,extra_days,&effective)) return NF_INVALID;
    return compare(today,effective)<0 ? NF_ACTIVE : NF_EXPIRED;
}
