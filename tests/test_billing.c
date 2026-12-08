#include <assert.h>
#include <stdio.h>
#include "billing.h"
#define D(y,m,d) ((nf_date){y,m,d})
static int same(nf_date a,nf_date b) {return a.year==b.year && a.month==b.month && a.day==b.day;}
int main(void) {
    nf_date x=D(2000,1,1);
    assert(nf_date_valid(D(2000,2,29)) && !nf_date_valid(D(2100,2,29)));
    assert(!nf_date_valid(D(2026,13,1)) && !nf_date_valid(D(2026,4,31)));
    assert(nf_cycle_advance(D(2026,1,31),31,1,&x) && same(x,D(2026,2,28)));
    assert(nf_cycle_advance(x,31,1,&x) && same(x,D(2026,3,31)));
    assert(nf_cycle_advance(D(2024,1,31),31,1,&x) && same(x,D(2024,2,29)));
    assert(nf_cycle_advance(D(2026,11,30),30,3,&x) && same(x,D(2027,2,28)));
    assert(!nf_cycle_advance(D(2026,3,30),31,1,&x) && same(x,D(2027,2,28)));
    assert(!nf_cycle_advance(D(9999,12,31),31,1,&x));
    assert(!nf_cycle_advance(D(2026,1,31),31,0,&x));
    assert(nf_effective_end(D(2024,2,28),2,&x) && same(x,D(2024,3,1)));
    assert(nf_effective_end(D(2026,12,31),1,&x) && same(x,D(2027,1,1)));
    assert(!nf_effective_end(D(9999,12,31),1,&x) && same(x,D(2027,1,1)));
    assert(!nf_effective_end(D(2026,1,1),-1,&x));
    assert(nf_access_state(NF_DEVICE_PENDING,0,0,D(2026,1,1),D(0,0,0),0)==NF_PENDING);
    assert(nf_access_state(NF_DEVICE_BLOCKED,0,1,D(0,0,0),D(0,0,0),0)==NF_BLOCKED);
    assert(nf_access_state(NF_DEVICE_APPROVED,1,1,D(0,0,0),D(0,0,0),0)==NF_BLOCKED);
    assert(nf_access_state(NF_DEVICE_APPROVED,0,1,D(0,0,0),D(0,0,0),0)==NF_FREE);
    assert(nf_access_state(NF_DEVICE_APPROVED,0,1,D(0,0,0),D(2026,1,1),0)==NF_INVALID);
    assert(nf_access_state(NF_DEVICE_APPROVED,0,0,D(2026,2,28),D(2026,2,28),1)==NF_ACTIVE);
    assert(nf_access_state(NF_DEVICE_APPROVED,0,0,D(2026,3,1),D(2026,2,28),1)==NF_EXPIRED);
    assert(nf_access_state(NF_DEVICE_APPROVED,0,0,D(2026,2,28),D(2026,2,28),0)==NF_EXPIRED);
    assert(nf_access_state(NF_DEVICE_APPROVED,0,0,D(0,0,0),D(2026,2,28),0)==NF_INVALID);
    puts("22 billing/access assertions passed");
    return 0;
}
