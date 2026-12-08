import test from 'node:test';
import assert from 'node:assert/strict';
import {states,canRequest,verifiedMac,graceReminder,formatBillAmounts} from '../ui/portal/app.mjs';
test('only verified unknown globally administered peers can request approval',()=>{const mac='04:00:00:00:00:aa';for(const key of Object.keys(states))assert.equal(canRequest(key,mac),key==='unknown');for(const invalid of [null,undefined,'02:00:00:00:00:aa','06:00:00:00:00:aa','0a:00:00:00:00:aa','0e:00:00:00:00:aa','01:00:00:00:00:aa','00:00:00:00:00:00','<script>']){assert.equal(verifiedMac(invalid),null);assert.equal(canRequest('unknown',invalid),false)}assert.equal(verifiedMac(mac),mac);assert.equal(canRequest('bogus',mac),false)});
test('all backend status values covered',()=>assert.deepEqual(Object.keys(states).sort(),['active','blocked','expired','free','pending','random_mac','unavailable','unknown']));

test('grace reminder uses exclusive cutoff and never shows for other states',()=>{assert.match(graceReminder('active','2026-12-07').detail,/07\/12\/2026/);for(const s of Object.keys(states))if(s!=='active')assert.equal(graceReminder(s,'2026-12-07'),null);for(const value of [null,'2026-02-30','<script>','2026-13-01'])assert.equal(graceReminder('active',value),null)});

test('configured fee and posted ledger balance remain separate, never double counted',()=>{assert.deepEqual(formatBillAmounts(50000,100000),{monthly:'৳500.00',outstanding:'৳1000.00',credit:'৳0.00'});assert.deepEqual(formatBillAmounts(65050,-10025),{monthly:'৳650.50',outstanding:'৳0.00',credit:'৳100.25'});assert.equal(formatBillAmounts(-1,0),null);assert.equal(formatBillAmounts('50000',0),null);assert.equal(formatBillAmounts(50000,NaN),null)});

test('custom notice retains system cutoff and is plain text',()=>{const v=graceReminder('active','2026-12-07','<b>Title</b>','Custom text');assert.equal(v.title,'<b>Title</b>');assert.match(v.detail,/Custom text.*07\/12\/2026/);assert.notEqual(graceReminder('active','2026-12-07','x','').title,'x')});
