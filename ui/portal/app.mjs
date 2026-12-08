// Status-only FAS landing page. Never trusts, sends or returns FAS tokens.
export const states=Object.freeze({unknown:'নতুন সংযোগ',pending:'অনুমোদনের অপেক্ষায়',blocked:'সংযোগ বন্ধ রয়েছে',expired:'মেয়াদ শেষ হয়েছে',active:'আপনার সংযোগ অনুমোদিত',free:'আপনার সংযোগ অনুমোদিত',unavailable:'সংযোগ যাচাই করা যাচ্ছে না'});
export function canRequest(state){return state==='unknown'}
// Pure presentation helper for future authenticated HTTPS billing view only.
// Do not attach these amounts to the current MAC-only HTTP status endpoint.
export function formatBillAmounts(fee,balance){
 if(!Number.isSafeInteger(fee)||fee<0||fee>1000000000000||!Number.isSafeInteger(balance))return null;
 const money=n=>{const a=Math.abs(n);return '৳'+Math.floor(a/100)+'.'+String(a%100).padStart(2,'0')};
 return {monthly:money(fee),outstanding:money(Math.max(0,balance)),credit:money(Math.max(0,-balance))};
}
export function graceReminder(state,cutoff,title,message){
 if(state!=='active'||typeof cutoff!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(cutoff))return null;
 const [y,m,d]=cutoff.split('-');const date=new Date(cutoff+'T00:00:00Z');
 if(!Number.isFinite(date.getTime())||date.toISOString().slice(0,10)!==cutoff)return null;
 const valid=(v,max)=>typeof v==='string'&&v.trim().length>0&&new TextEncoder().encode(v).length<=max&&!/[\u0000-\u001f\u007f]/.test(v);
 const custom=valid(title,240)&&valid(message,1200);
 return {title:custom?title:'আপনার ইন্টারনেটের মেয়াদ শেষ হয়েছে।',detail:(custom?message:'অনুগ্রহ করে বিল পরিশোধ করুন।')+` ${d}/${m}/${y} তারিখ রাত ১২টা (দিনের শুরু, বাংলাদেশ সময়) থেকে আপনার সংযোগ বন্ধ হবে। গ্রেস পিরিয়ডে ইন্টারনেট সচল থাকবে।`};
}
if(typeof document!=='undefined'){
 const $=id=>document.getElementById(id);let busy=false,timer=0;
 // Remove upstream FAS query from visible URL; no auto redirect or authaction.
 if(location.search||location.hash){try{history.replaceState(null,'',location.pathname)}catch{}}
 async function run(request=false){
  if(busy||document.hidden)return;busy=true;clearTimeout(timer);$('refresh').disabled=true;$('request').disabled=true;
  const ctrl=new AbortController(),timeout=setTimeout(()=>ctrl.abort(),5000);
  let state='unavailable',grace=null;
  try{const response=await fetch('/cgi-bin/netflow-portal/'+(request?'request':'status'),{method:request?'POST':'GET',headers:request?{'Content-Type':'application/json'}:{},credentials:'omit',cache:'no-store',redirect:'error',signal:ctrl.signal});if(response.ok){const v=await response.json();if(Object.hasOwn(states,v.state)){state=v.state;grace=graceReminder(state,v.grace_until,v.grace_title,v.grace_message)}}}catch{}finally{clearTimeout(timeout)}
  $('status').textContent=grace?grace.title:states[state];$('request').hidden=!canRequest(state);$('request').disabled=false;$('refresh').disabled=false;busy=false;
  $('detail').textContent=grace?grace.detail:(state==='active'||state==='free')?'অনুমোদন পাওয়া গেছে। এটি সরাসরি ইন্টারনেট connectivity test নয়।':'আপনার অনুমোদন ও বিলের অবস্থা স্বয়ংক্রিয়ভাবে যাচাই করা হবে।';
  if(!document.hidden)timer=setTimeout(run,15000);
 }
 $('request').addEventListener('click',()=>run(true));$('refresh').addEventListener('click',()=>run());document.addEventListener('visibilitychange',()=>{clearTimeout(timer);if(!document.hidden)run()});run();
}
