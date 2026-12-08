import test from 'node:test';
import assert from 'node:assert/strict';
import {states,canRequest,graceReminder} from '../ui/portal/app.mjs';
test('only unknown clients can request approval',()=>{for(const key of Object.keys(states))assert.equal(canRequest(key),key==='unknown');assert.equal(canRequest('bogus'),false)});
test('all backend status values covered',()=>assert.deepEqual(Object.keys(states).sort(),['active','blocked','expired','free','pending','unavailable','unknown']));

test('grace reminder uses exclusive cutoff and never shows for other states',()=>{assert.match(graceReminder('active','2026-12-07').detail,/07\/12\/2026/);for(const s of Object.keys(states))if(s!=='active')assert.equal(graceReminder(s,'2026-12-07'),null);for(const value of [null,'2026-02-30','<script>','2026-13-01'])assert.equal(graceReminder('active',value),null)});
