import test from 'node:test';
import assert from 'node:assert/strict';
import {validCadence,formatBytes,pollDelay,billingDate,billingMoney,personalRows} from '../ui/accounting/app.mjs';
test('cadence constraints match API',()=>{assert.equal(validCadence(15,60),true);assert.equal(validCadence(60,30),false);assert.equal(validCadence(7,60),false);assert.equal(validCadence(60,300),true);assert.equal(validCadence('15',60),false)});
test('byte formatting preserves large integer precision',()=>{assert.equal(formatBytes('0'),'0 B');assert.equal(formatBytes('1024'),'1.0 KiB');assert.equal(formatBytes('9007199254740993'),'8.0 PiB');assert.equal(formatBytes(-1),'—');assert.equal(formatBytes('1e3'),'—')});
test('bounded adaptive polling',()=>{assert.equal(pollDelay(5),5000);assert.equal(pollDelay(60),60000);assert.equal(pollDelay(0),15000)});

test('billing presentation keeps ISO dates and integer paisa',()=>{assert.equal(billingDate('2099-02-28'),'28/02/2099');assert.equal(billingDate(null),'—');assert.equal(billingMoney(30001),'৳300.01');assert.equal(billingMoney(-1),'-৳0.01');assert.equal(billingMoney('100'),'—')});

test('personal inventory validates observed, unavailable and hostile rows',()=>{const row={ip:'192.168.1.20',mac:'02:00:00:00:00:20',connection_type:'unknown',router:'unknown'},v={state:'observed',observed_at:1796700000,items:[row]};assert.deepEqual(personalRows(v),[{ip:row.ip,mac:row.mac}]);assert.equal(personalRows({state:'unavailable',items:[]}),null);assert.throws(()=>personalRows({...v,items:[row,row]}));assert.throws(()=>personalRows({...v,items:[{...row,mac:'<script>'}]}));assert.throws(()=>personalRows({...v,items:[{...row,router:'guessed'}]}));assert.throws(()=>personalRows({state:'unavailable',items:[row]}))});
