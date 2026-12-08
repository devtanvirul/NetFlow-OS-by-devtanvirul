import test from 'node:test';
import assert from 'node:assert/strict';
import {states,canRequest} from '../ui/portal/app.mjs';
test('only unknown clients can request approval',()=>{for(const key of Object.keys(states))assert.equal(canRequest(key),key==='unknown');assert.equal(canRequest('bogus'),false)});
test('all backend status values covered',()=>assert.deepEqual(Object.keys(states).sort(),['active','blocked','expired','free','pending','unavailable','unknown']));
