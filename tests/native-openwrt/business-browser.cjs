// Management browser in isolated namespace; trust only this generated test key.
const fs=require('node:fs');
const {chromium}=require('/lab/browser/node_modules/playwright');
let stage='launch';
(async()=>{
 const password=fs.readFileSync(process.argv[2],'utf8').trim();
 const pin=fs.readFileSync(process.argv[3],'utf8').trim();
 if(!/^[A-Za-z0-9+/]{43}=$/.test(pin))throw Error('bad SPKI pin');
 const browser=await chromium.launch({channel:'chromium',headless:true,args:['--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--no-proxy-server','--ignore-certificate-errors-spki-list='+pin]});
 try{
  const page=await browser.newPage(), errors=[];
  page.on('pageerror',()=>errors.push('script error'));
  const signIn=async()=>{
   stage='navigate';await page.goto('https://192.168.1.1/setup.html',{waitUntil:'domcontentloaded'});
   stage='fill';await page.locator('#setup-user').fill('fixture');
   await page.locator('#setup-password').fill(password);
   stage='login-response';
   const business=page.waitForResponse(r=>r.url().endsWith('/settings/business')&&r.request().method()==='GET',{timeout:15000});
   business.catch(()=>{});
   const [login]=await Promise.all([page.waitForResponse(r=>r.url().endsWith('/login')&&r.request().method()==='POST',{timeout:10000}),page.locator('#setup-login button').click()]);
   if(!login.ok())throw Error('login-status-'+login.status());
   stage='load-settings';const settings=await business;
   if(!settings.ok())throw Error('business-status-'+settings.status());
   await page.locator('#business-save:enabled').waitFor({state:'visible',timeout:10000});
  };
  stage='sign-in';await signIn();
  stage='save';
  const values={brand_name:'Fixture Broadband',accent:'#123abc',bkash_number:'',default_fee_minor:'42500'};
  for(const [id,value] of Object.entries(values))await page.locator('#'+id).fill(value);
  const [reply]=await Promise.all([page.waitForResponse(r=>r.url().endsWith('/settings/business')&&r.request().method()==='POST'),page.locator('#business-save').click()]);
  if(!reply.ok())throw Error('save failed');
  await page.locator('#setup-message').filter({hasText:'Business settings saved'}).waitFor();
  stage='relogin';await page.locator('#setup-logout').click();
  await page.locator('#setup-signin').waitFor({state:'visible'});
  await signIn();
  for(const [id,value] of Object.entries(values))if(await page.locator('#'+id).inputValue()!==value)throw Error('settings not persisted');
  if(await page.evaluate(()=>localStorage.length||sessionStorage.length)||errors.length)throw Error('unexpected storage or script error');
  stage='done';
 }finally{await browser.close()}
})().catch(e=>{const category=String(e.message||'').match(/net::ERR_[A-Z_]+|login-status-\d+|business-status-\d+|Execution context was destroyed/)?.[0]||'other';console.error('FAIL: business browser stage='+stage+' type='+e.name+' category='+category);process.exit(1)});
