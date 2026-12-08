// Chromium runs inside the isolated subscriber network, no host mounts.
const {chromium}=require('/lab/browser/node_modules/playwright');
let stage='launch';
(async()=>{
 const browser=await chromium.launch({headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--no-proxy-server']});
 try {
  stage='new-page';
  const page=await browser.newPage();
  const errors=[];
  page.on('pageerror',()=>errors.push('script error'));
  stage='navigate';
  await page.goto('http://10.77.30.1:8080/index.html?fas=synthetic',{waitUntil:'domcontentloaded'});
  stage='request-visible';
  await page.locator('#request').waitFor({state:'visible',timeout:10000});
  stage='device-mac';
  if((await page.locator('#mac-value').textContent())!=='04:00:00:00:00:01')throw Error('observed MAC missing');
  stage='query-cleared';
  await page.waitForURL(u=>!u.search,{timeout:5000});
  stage='request-click';
  const [reply]=await Promise.all([
   page.waitForResponse(r=>r.url().endsWith('/cgi-bin/netflow-portal/request')&&r.request().method()==='POST',{timeout:10000}),
   page.locator('#request').click()
  ]);
  stage='pending-response';
  if(!reply.ok()||(await reply.json()).state!=='pending')throw Error('request response not pending');
  stage='pending-status';
  await page.locator('#status').filter({hasText:'অপেক্ষায়'}).waitFor({state:'visible',timeout:10000});
  stage='button-hidden';
  await page.locator('#request').waitFor({state:'hidden',timeout:5000});
  stage='script-errors';
  if(errors.length)throw Error('browser script failed');
 } finally {await browser.close();}
})().catch(e=>{console.error('FAIL: real portal browser flow stage='+stage+' type='+e.name);process.exit(1)});
