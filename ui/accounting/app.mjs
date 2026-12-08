// Candidate management-only UI; no credentials or simulated state persisted.
export function validCadence(c,k){return [5,10,15,30,60].includes(c)&&[30,60,120,300].includes(k)&&k>=c}
export function formatBytes(value){
 if(typeof value!=='string'||!/^(0|[1-9][0-9]{0,18})$/.test(value))return '—';
 let n=BigInt(value),d=1n,i=0;const units=['B','KiB','MiB','GiB','TiB','PiB','EiB'];
 while(i<units.length-1&&n>=d*1024n){d*=1024n;i++}
 return i?String(n/d)+'.'+String((n%d)*10n/d)+' '+units[i]:String(n)+' B';
}
export function pollDelay(c){return [5,10,15,30,60].includes(c)?c*1000:15000}
export function billingDate(v){return typeof v==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(v)?v.slice(8,10)+'/'+v.slice(5,7)+'/'+v.slice(0,4):'—'}
export function graceQuoteText(v,id){
 if(!v||v.customer_id!==id||!['monthly_minor','posted_balance_minor','deferred_minor','payable_minor','unpaid_deferred_periods'].every(k=>Number.isSafeInteger(v[k]))||v.monthly_minor<0||v.deferred_minor<0||v.deferred_minor>Math.max(0,v.posted_balance_minor)||v.unpaid_deferred_periods<0||v.payable_minor!==Math.max(0,v.monthly_minor+v.posted_balance_minor)||['cycle_end','grace_until','renewed_end'].some(k=>billingDate(v[k])==='—'))throw Error('Invalid grace quote.');
 return 'Monthly fee: '+billingMoney(v.monthly_minor)+' · Posted balance (negative = credit): '+billingMoney(v.posted_balance_minor)+' · Deferred due included: '+billingMoney(v.deferred_minor)+' · Total for one renewal: '+billingMoney(v.payable_minor)+' · Cutoff: '+billingDate(v.grace_until);
}
export function billingMoney(v){if(!Number.isSafeInteger(v))return '—';const n=Math.abs(v);return (v<0?'-':'')+'৳'+Math.floor(n/100)+'.'+String(n%100).padStart(2,'0')}
export function personalRows(v){
 if(!v||!['observed','unavailable'].includes(v.state)||!Array.isArray(v.items)||v.items.length>253)throw Error('Invalid personal inventory.');
 if(v.state==='unavailable'){if(v.items.length)throw Error('Invalid unavailable inventory.');return null}
 if(!Number.isSafeInteger(v.observed_at)||v.observed_at<1577836800)throw Error('Invalid observation time.');
 const seen=new Set();
 return v.items.map(x=>{
  if(!x||typeof x.ip!=='string'||typeof x.mac!=='string'||!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(x.mac)||x.connection_type!=='unknown'||x.router!=='unknown')throw Error('Invalid device row.');
  const p=x.ip.split('.');if(p.length!==4||p.some(a=>! /^(0|[1-9][0-9]{0,2})$/.test(a)||Number(a)>255)||seen.has(x.ip))throw Error('Invalid device address.');
  seen.add(x.ip);return {ip:x.ip,mac:x.mac};
 });
}
if(typeof document!=='undefined'){
 const $=id=>document.getElementById(id),base='/cgi-bin/netflow-admin';
 let token='',timer=0,epoch=0,busy=false,canWrite=false,collection=15,controller=null,billing=null,pending=null,portalLoaded=false;
 const message=s=>$('message').textContent=s;
 const clearSnapshot=()=>{$('state').textContent='Unavailable';$('up').textContent='—';$('down').textContent='—';$('age').textContent='No verified sample.'};
 function schedule(){clearTimeout(timer);if(token&&!document.hidden&&!busy)timer=setTimeout(refresh,pollDelay(collection))}
 function reset(){portalLoaded=false;$('portal-panel').hidden=true;$('portal-form').reset();$('portal-save').disabled=true;$('grace-title').disabled=true;$('grace-message').disabled=true;clearPersonal();$('personal-panel').hidden=true;clearBilling();$('billing-customer').replaceChildren();$('billing-panel').hidden=true;epoch++;token='';clearTimeout(timer);controller?.abort();controller=null;busy=false;canWrite=false;$('signin').hidden=false;$('workspace').hidden=true;$('logout').hidden=true;$('password').value='';clearSnapshot();$('save').disabled=true;$('collection').disabled=true;$('checkpoint').disabled=true}
 async function request(path,data,auth=true){
  if(location.protocol!=='https:')throw Error('Trusted HTTPS is required.');
  const abort=new AbortController();controller=abort;const timeout=setTimeout(()=>abort.abort(),8000);
  try{const headers={Accept:'application/json'};if(auth)headers.Authorization='Bearer '+token;if(data!==undefined)headers['Content-Type']='application/json';
   const res=await fetch(base+path,{method:data===undefined?'GET':'POST',headers,body:data===undefined?undefined:JSON.stringify(data),credentials:'omit',cache:'no-store',redirect:'error',signal:abort.signal});
   if(res.status===401&&auth){reset();throw Error('Session expired. Sign in again.')}
   if(!res.ok)throw Error('Request failed (HTTP '+res.status+').');
   return await res.json();
  }finally{clearTimeout(timeout);if(controller===abort)controller=null}
 }
 function choices(){billingButtons();$('portal-load').disabled=busy||!canWrite;$('portal-save').disabled=busy||!canWrite||!portalLoaded;$('grace-title').disabled=busy||!canWrite||!portalLoaded;$('grace-message').disabled=busy||!canWrite||!portalLoaded;$('personal-refresh').disabled=busy||!canWrite;let c=Number($('collection').value);for(const opt of $('checkpoint').options)opt.disabled=Number(opt.value)<c;if(Number($('checkpoint').value)<c)$('checkpoint').value='60';$('save').disabled=!canWrite||busy||!validCadence(c,Number($('checkpoint').value))}
 function applySettings(v){if(!validCadence(v.collection_seconds,v.checkpoint_seconds)||typeof v.can_write!=='boolean')throw Error('Invalid settings response.');
  collection=v.collection_seconds;canWrite=v.can_write;$('collection').value=String(collection);$('checkpoint').value=String(v.checkpoint_seconds);$('collection').disabled=!canWrite;$('checkpoint').disabled=!canWrite;
  $('window').textContent='Stored cadence: '+collection+'s / '+v.checkpoint_seconds+'s · nominal unsaved window ~'+(collection+v.checkpoint_seconds+5)+'s (not guaranteed).';choices()}
 function clearPersonal(){$('personal-list').replaceChildren();$('personal-state').textContent='Not observed.'}
 $('personal-refresh').addEventListener('click',()=>run(async()=>{
  clearPersonal();const e=epoch;
  try{const rows=personalRows(await request('/devices/personal'));if(e!==epoch)return;
   if(rows===null){$('personal-state').textContent='Observation unavailable.';return}
   $('personal-state').textContent=rows.length+' reachable IPv4 addresses observed on Personal LAN.';
   for(const row of rows){const li=document.createElement('li');li.textContent=row.ip+' · '+row.mac+' · Router / connection: Unknown';$('personal-list').append(li)}
  }catch(err){if(e===epoch){clearPersonal();$('personal-state').textContent='Observation unavailable.'}throw err}
 }));
 function clearBilling(){$('grace-result').textContent='';billing=null;pending=null;$('billing-result').textContent='No verified billing snapshot.';$('defer').disabled=true}
 function billingButtons(){$('grace-preview').disabled=busy||!canWrite||!$('billing-customer').value;$('billing-load').disabled=busy||!canWrite;$('billing-customer').disabled=busy||!canWrite;$('billing-read').disabled=busy||!canWrite||!$('billing-customer').value;$('defer').disabled=busy||!canWrite||!billing||billing.blocked||billing.archived||billing.fee_minor<=0}
 function showBilling(v,id){
  if(v.customer_id!==id||!Number.isSafeInteger(v.balance_minor)||!Number.isSafeInteger(v.unpaid_minor)||!Number.isSafeInteger(v.fee_minor)||!Number.isInteger(v.unpaid_periods)||!Number.isInteger(v.partial_periods)||v.unpaid_periods<0||v.partial_periods<0||v.partial_periods>v.unpaid_periods||typeof v.blocked!=='boolean'||typeof v.archived!=='boolean'||billingDate(v.cycle_end)==='—')throw Error('Invalid billing response.');
  billing=v;$('billing-result').textContent='Cycle end: '+billingDate(v.cycle_end)+' · Balance: '+billingMoney(v.balance_minor)+' · Unpaid deferred months: '+v.unpaid_periods+' ('+v.partial_periods+' partial) · Deferred due: '+billingMoney(v.unpaid_minor)+(v.blocked?' · Blocked':'')+(v.archived?' · Archived':'');billingButtons();
 }
 $('billing-load').addEventListener('click',()=>run(async()=>{clearBilling();const v=await request('/customers');if(!Array.isArray(v.items))throw Error('Invalid customer response.');const select=$('billing-customer');select.replaceChildren(new Option('Select customer',''));for(const x of v.items){if(x.kind==='monthly'&&Number.isSafeInteger(x.id)&&x.id>0&&typeof x.name==='string')select.add(new Option(x.name+' (#'+x.id+')',String(x.id)))}$('billing-list-note').textContent=v.truncated?'First 100 customers only; further pagination is pending.':'Select a monthly customer.'}));
 $('billing-customer').addEventListener('change',()=>{clearBilling();billingButtons()});
 $('billing-read').addEventListener('click',()=>run(async()=>{const id=Number($('billing-customer').value);clearBilling();if(!Number.isSafeInteger(id)||id<=0)return;showBilling(await request('/billing/deferred/'+id),id)}));
 $('grace-preview').addEventListener('click',()=>run(async()=>{const id=Number($('billing-customer').value);$('grace-result').textContent='';if(!Number.isSafeInteger(id)||id<=0)return;try{$('grace-result').textContent=graceQuoteText(await request('/billing/grace/'+id),id)}catch(e){$('grace-result').textContent='No verified grace quote. The customer must be in an eligible grace period.';throw e}}));
 $('defer').addEventListener('click',()=>{if(!billing||billing.blocked||billing.archived||billing.fee_minor<=0)return;const id=billing.customer_id,date=billing.cycle_end;if(!window.confirm('Extend one billing month without recording a payment?'))return;run(async()=>{$('grace-result').textContent='';if(!pending)pending={customer_id:id,expected_cycle_end:date,key:crypto.randomUUID()};try{const v=await request('/billing/defer',pending);pending=null;showBilling(v,id);message('Billing saved. Internet access depends on the next policy reconciliation.')}catch(err){billing=null;$('billing-result').textContent='Outcome not confirmed. Read current billing status before any further action.';throw err}})});
 async function snapshot(){const v=await request('/traffic/snapshot');if(!['fresh','stale'].includes(v.state)){clearSnapshot();return}
  $('state').textContent=v.state==='fresh'?'Fresh sample':'Stale sample';$('up').textContent=formatBytes(v.generation_up_bytes);$('down').textContent=formatBytes(v.generation_down_bytes);
  $('age').textContent='Sample age: '+String(v.age_seconds)+'s · generation '+String(v.generation)+' · '+String(v.customer_count)+' tracked customers. Not a connectivity or security status.'}
 async function run(task){if(busy)return;busy=true;clearTimeout(timer);const e=epoch;$('refresh').disabled=true;choices();try{await task()}catch(err){if(e===epoch||!token)message(err.message||'Request failed.')}finally{if(e===epoch){busy=false;$('refresh').disabled=false;choices();schedule()}}}
 function refresh(){if(!token||document.hidden)return;run(async()=>{try{await snapshot();message('')}catch(e){clearSnapshot();throw e}})}
 $('login').addEventListener('submit',e=>{e.preventDefault();run(async()=>{const password=$('password').value;$('password').value='';const v=await request('/login',{username:$('username').value,password},false);if(typeof v.token!=='string'||!/^[a-f0-9]{64}$/.test(v.token))throw Error('Invalid session response.');
  token=v.token;try{applySettings(await request('/settings/accounting'));$('billing-panel').hidden=!canWrite;$('personal-panel').hidden=!canWrite;$('portal-panel').hidden=!canWrite;$('signin').hidden=true;$('workspace').hidden=false;$('logout').hidden=false;await snapshot();message('')}catch(err){reset();throw err}})});
 function portalValues(v){if(typeof v.grace_title!=='string'||typeof v.grace_message!=='string')throw Error('Invalid portal response.');$('grace-title').value=v.grace_title;$('grace-message').value=v.grace_message;portalLoaded=true}
 $('portal-load').addEventListener('click',()=>run(async()=>{portalLoaded=false;portalValues(await request('/settings/portal'));message('Portal message loaded.')}));
 $('portal-form').addEventListener('submit',e=>{e.preventDefault();if(!canWrite||!portalLoaded)return;const data={grace_title:$('grace-title').value,grace_message:$('grace-message').value};const size=v=>new TextEncoder().encode(v).length;if(size(data.grace_title)>240||size(data.grace_message)>1200){message('Message exceeds the UTF-8 byte limit.');return}run(async()=>{portalValues(await request('/settings/portal',data));message('Portal message saved. Billing and network access are unchanged.')})});
 $('settings').addEventListener('submit',e=>{e.preventDefault();const c=Number($('collection').value),k=Number($('checkpoint').value);if(!canWrite||!validCadence(c,k))return;run(async()=>{applySettings(await request('/settings/accounting',{collection_seconds:c,checkpoint_seconds:k}));message('Configuration saved. Runtime applies it at a subsequent policy tick.')})});
 $('collection').addEventListener('change',choices);$('checkpoint').addEventListener('change',choices);$('refresh').addEventListener('click',refresh);
 $('logout').addEventListener('click',()=>{if(busy){reset();message('Local session cleared. Server revocation was not confirmed.');return}run(async()=>{try{await request('/logout',{});reset();message('Signed out.')}catch(e){reset();throw Error('Local session cleared. Server revocation was not confirmed.')}})});
 document.addEventListener('visibilitychange',()=>{if(document.hidden)clearTimeout(timer);else refresh()});
 if(location.protocol!=='https:'){$('login').querySelector('button').disabled=true;message('Trusted HTTPS is required. This candidate is not mounted on a live router.')}
}
