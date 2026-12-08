// Status-only FAS landing page. Never trusts, sends or returns FAS tokens.
export const states=Object.freeze({unknown:'নতুন সংযোগ',pending:'অনুমোদনের অপেক্ষায়',blocked:'সংযোগ বন্ধ রয়েছে',expired:'মেয়াদ শেষ হয়েছে',active:'আপনার সংযোগ অনুমোদিত',free:'আপনার সংযোগ অনুমোদিত',unavailable:'সংযোগ যাচাই করা যাচ্ছে না'});
export function canRequest(state){return state==='unknown'}
if(typeof document!=='undefined'){
 const $=id=>document.getElementById(id);let busy=false,timer=0;
 // Remove upstream FAS query from visible URL; no auto redirect or authaction.
 if(location.search||location.hash){try{history.replaceState(null,'',location.pathname)}catch{}}
 async function run(request=false){
  if(busy||document.hidden)return;busy=true;clearTimeout(timer);$('refresh').disabled=true;$('request').disabled=true;
  const ctrl=new AbortController(),timeout=setTimeout(()=>ctrl.abort(),5000);
  let state='unavailable';
  try{const response=await fetch('/cgi-bin/netflow-portal/'+(request?'request':'status'),{method:request?'POST':'GET',headers:request?{'Content-Type':'application/json'}:{},credentials:'omit',cache:'no-store',redirect:'error',signal:ctrl.signal});if(response.ok){const v=await response.json();if(Object.hasOwn(states,v.state))state=v.state}}catch{}finally{clearTimeout(timeout)}
  $('status').textContent=states[state];$('request').hidden=!canRequest(state);$('request').disabled=false;$('refresh').disabled=false;busy=false;
  $('detail').textContent=(state==='active'||state==='free')?'অনুমোদন পাওয়া গেছে। এটি সরাসরি ইন্টারনেট connectivity test নয়।':'আপনার অনুমোদন ও বিলের অবস্থা স্বয়ংক্রিয়ভাবে যাচাই করা হবে।';
  if(!document.hidden)timer=setTimeout(run,15000);
 }
 $('request').addEventListener('click',()=>run(true));$('refresh').addEventListener('click',()=>run());document.addEventListener('visibilitychange',()=>{clearTimeout(timer);if(!document.hidden)run()});run();
}
