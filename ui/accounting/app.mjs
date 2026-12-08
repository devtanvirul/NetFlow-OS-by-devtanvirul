// Candidate management-only UI; no credentials or simulated state persisted.
export function validCadence(c,k){return [5,10,15,30,60].includes(c)&&[30,60,120,300].includes(k)&&k>=c}
export function formatBytes(value){
 if(typeof value!=='string'||!/^(0|[1-9][0-9]{0,18})$/.test(value))return '—';
 let n=BigInt(value),d=1n,i=0;const units=['B','KiB','MiB','GiB','TiB','PiB','EiB'];
 while(i<units.length-1&&n>=d*1024n){d*=1024n;i++}
 return i?String(n/d)+'.'+String((n%d)*10n/d)+' '+units[i]:String(n)+' B';
}
export function pollDelay(c){return [5,10,15,30,60].includes(c)?c*1000:15000}
if(typeof document!=='undefined'){
 const $=id=>document.getElementById(id),base='/cgi-bin/netflow-admin';
 let token='',timer=0,epoch=0,busy=false,canWrite=false,collection=15,controller=null;
 const message=s=>$('message').textContent=s;
 const clearSnapshot=()=>{$('state').textContent='Unavailable';$('up').textContent='—';$('down').textContent='—';$('age').textContent='No verified sample.'};
 function schedule(){clearTimeout(timer);if(token&&!document.hidden&&!busy)timer=setTimeout(refresh,pollDelay(collection))}
 function reset(){epoch++;token='';clearTimeout(timer);controller?.abort();controller=null;busy=false;canWrite=false;$('signin').hidden=false;$('workspace').hidden=true;$('logout').hidden=true;$('password').value='';clearSnapshot();$('save').disabled=true;$('collection').disabled=true;$('checkpoint').disabled=true}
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
 function choices(){let c=Number($('collection').value);for(const opt of $('checkpoint').options)opt.disabled=Number(opt.value)<c;if(Number($('checkpoint').value)<c)$('checkpoint').value='60';$('save').disabled=!canWrite||busy||!validCadence(c,Number($('checkpoint').value))}
 function applySettings(v){if(!validCadence(v.collection_seconds,v.checkpoint_seconds)||typeof v.can_write!=='boolean')throw Error('Invalid settings response.');
  collection=v.collection_seconds;canWrite=v.can_write;$('collection').value=String(collection);$('checkpoint').value=String(v.checkpoint_seconds);$('collection').disabled=!canWrite;$('checkpoint').disabled=!canWrite;
  $('window').textContent='Stored cadence: '+collection+'s / '+v.checkpoint_seconds+'s · nominal unsaved window ~'+(collection+v.checkpoint_seconds+5)+'s (not guaranteed).';choices()}
 async function snapshot(){const v=await request('/traffic/snapshot');if(!['fresh','stale'].includes(v.state)){clearSnapshot();return}
  $('state').textContent=v.state==='fresh'?'Fresh sample':'Stale sample';$('up').textContent=formatBytes(v.generation_up_bytes);$('down').textContent=formatBytes(v.generation_down_bytes);
  $('age').textContent='Sample age: '+String(v.age_seconds)+'s · generation '+String(v.generation)+' · '+String(v.customer_count)+' tracked customers. Not a connectivity or security status.'}
 async function run(task){if(busy)return;busy=true;clearTimeout(timer);const e=epoch;$('refresh').disabled=true;choices();try{await task()}catch(err){if(e===epoch||!token)message(err.message||'Request failed.')}finally{if(e===epoch){busy=false;$('refresh').disabled=false;choices();schedule()}}}
 function refresh(){if(!token||document.hidden)return;run(async()=>{try{await snapshot();message('')}catch(e){clearSnapshot();throw e}})}
 $('login').addEventListener('submit',e=>{e.preventDefault();run(async()=>{const password=$('password').value;$('password').value='';const v=await request('/login',{username:$('username').value,password},false);if(typeof v.token!=='string'||!/^[a-f0-9]{64}$/.test(v.token))throw Error('Invalid session response.');
  token=v.token;try{applySettings(await request('/settings/accounting'));$('signin').hidden=true;$('workspace').hidden=false;$('logout').hidden=false;await snapshot();message('')}catch(err){reset();throw err}})});
 $('settings').addEventListener('submit',e=>{e.preventDefault();const c=Number($('collection').value),k=Number($('checkpoint').value);if(!canWrite||!validCadence(c,k))return;run(async()=>{applySettings(await request('/settings/accounting',{collection_seconds:c,checkpoint_seconds:k}));message('Configuration saved. Runtime applies it at a subsequent policy tick.')})});
 $('collection').addEventListener('change',choices);$('checkpoint').addEventListener('change',choices);$('refresh').addEventListener('click',refresh);
 $('logout').addEventListener('click',()=>{if(busy){reset();message('Local session cleared. Server revocation was not confirmed.');return}run(async()=>{try{await request('/logout',{});reset();message('Signed out.')}catch(e){reset();throw Error('Local session cleared. Server revocation was not confirmed.')}})});
 document.addEventListener('visibilitychange',()=>{if(document.hidden)clearTimeout(timer);else refresh()});
 if(location.protocol!=='https:'){$('login').querySelector('button').disabled=true;message('Trusted HTTPS is required. This candidate is not mounted on a live router.')}
}
