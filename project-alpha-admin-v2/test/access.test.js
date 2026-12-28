const {test}=require('node:test');
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const net=require('node:net');
const {once}=require('node:events');
test('Jóváhagyás, rangvédelem, munkamenet, tartósság',async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'alpha-test-'));
  const sock=net.createServer();sock.listen(0,'127.0.0.1');await once(sock,'listening');const port=sock.address().port;await new Promise(r=>sock.close(r));
  const origin='http://localhost:'+port,base='http://127.0.0.1:'+port,pass='test-only-password-123!';
  let child;
  async function boot(extra={}){
    const env={...process.env,PORT:String(port),APP_ORIGIN:origin,DATA_DIR:dir,OWNER_USERNAME:'owner',OWNER_PASSWORD:pass,NODE_ENV:'test',...extra};
    delete env.DATABASE_URL;delete env.RENDER;delete env.RENDER_EXTERNAL_URL;
    child=spawn(process.execPath,['server.js'],{cwd:path.join(__dirname,'..'),env,stdio:['ignore','pipe','pipe']});
    let logs='';child.stderr.on('data',d=>logs+=d);
    for(let i=0;i<100;i++){if(child.exitCode!==null)throw Error(logs);try{const r=await fetch(base+'/health');if(r.ok)return}catch{}await new Promise(r=>setTimeout(r,50))}
    throw Error('Server did not start '+logs);
  }
  async function stop(){if(child&&child.exitCode===null){const exited=once(child,'exit');child.kill();await exited}}
  t.after(async()=>{await stop();fs.rmSync(dir,{recursive:true,force:true})});
  async function req(route,method='GET',data={},cookie='',customOrigin=origin){
    const headers={};if(cookie)headers.Cookie=cookie;
    if(method!=='GET')Object.assign(headers,{'Content-Type':'application/json','X-PA-Request':'1',Origin:customOrigin});
    const r=await fetch(base+route,{method,headers,body:method==='GET'?undefined:JSON.stringify(data),redirect:'manual'});
    return {status:r.status,data:r.headers.get('content-type')?.includes('json')?await r.json():await r.text(),cookie:r.headers.get('set-cookie')?.split(';')[0]};
  }
  const register=async username=>req('/api/register','POST',{username,password:pass,role:'Tulajdonos',status:'active'});
  const login=async username=>req('/api/login','POST',{username,password:pass});
  await boot();
  assert.equal((await req('/panel')).status,303);
  assert.equal((await req('/panel.html')).status,404);
  assert.equal((await req('/api/users')).status,401);
  assert.equal((await req('/api/register','POST',{username:'evil',password:pass},'','https://evil.example')).status,403);
  assert.equal((await register('member')).status,201);
  assert.equal((await register('MEMBER')).status,409);
  assert.equal((await login('member')).status,403);
  const own=await login('owner');assert.equal(own.status,200);assert.ok(own.cookie);
  const c=own.cookie;
  assert.equal((await req('/panel','GET',{},c)).status,200);
  const pending=(await req('/api/requests','GET',{},c)).data.requests;
  assert.equal(pending[0].status,'pending');const member=pending[0].id;
  assert.equal((await req('/api/requests/'+member,'PATCH',{action:'approve',role:'Tulajdonos'},c)).status,400);
  assert.equal((await req('/api/requests/'+member,'PATCH',{action:'approve',role:'Fejlesztő'},c)).status,200);
  const memberLogin=await login('member');assert.equal(memberLogin.status,200);
  const mc=memberLogin.cookie;
  assert.equal((await req('/api/me','GET',{},mc)).data.user.role,'Fejlesztő');
  assert.equal((await req('/api/requests','GET',{},mc)).status,403);
  assert.equal((await register('rejectme')).status,201);
  const rejected=(await req('/api/requests','GET',{},c)).data.requests.find(x=>x.username==='rejectme').id;
  assert.equal((await req('/api/requests/'+rejected,'PATCH',{action:'approve',role:'Admin 1'},mc)).status,403);
  assert.equal((await req('/api/requests/'+rejected,'PATCH',{action:'reject'},c)).status,200);
  assert.equal((await login('rejectme')).status,403);
  const myId=(await req('/api/me','GET',{},c)).data.user.id;
  assert.equal((await req('/api/users/'+myId,'PATCH',{action:'disable'},mc)).status,403);
  assert.equal((await req('/api/users/'+myId,'PATCH',{action:'disable'},c)).status,403);
  assert.equal((await req('/api/users/'+member,'PATCH',{action:'role',role:'Tulajdonos'},c)).status,400);
  assert.equal((await req('/api/users/'+member,'PATCH',{action:'role',role:'Admin 1'},c)).status,200);
  assert.equal((await req('/api/me','GET',{},mc)).status,401);
  const low=(await login('member')).cookie;
  assert.equal((await req('/api/audit','GET',{},low)).status,403);
  assert.equal((await req('/api/users/'+member,'PATCH',{action:'disable'},c)).status,200);
  assert.equal((await req('/api/me','GET',{},low)).status,401);
  assert.equal((await login('member')).status,403);
  assert.equal((await req('/api/users/'+member,'PATCH',{action:'enable'},c)).status,200);
  assert.equal((await login('member')).status,200);
  // Configurable permissions are enforced server-side and survive restart.
  const configured=(await login('member')).cookie;
  assert.equal((await req('/api/permissions','GET',{},configured)).status,403);
  assert.equal((await req('/api/permissions','PATCH',{role:'Admin 1',permissions:['audit.view']},configured)).status,403);
  assert.equal((await req('/api/permissions','PATCH',{role:'Tulajdonos',permissions:[]},c)).status,400);
  assert.equal((await req('/api/permissions','PATCH',{role:'Admin 1',permissions:['users.role']},c)).status,400);
  assert.equal((await req('/api/permissions','PATCH',{role:'Admin 1',permissions:['audit.view']},c)).status,200);
  assert.equal((await req('/api/users','GET',{},configured)).status,403);
  assert.equal((await req('/api/audit','GET',{},configured)).status,200);
  assert.equal((await req('/api/requests','GET',{},configured)).status,403);
  assert.equal((await req('/api/overview','GET',{},configured)).data.counts,null);
  assert.equal((await req('/api/password','POST',{currentPassword:'not-the-password',newPassword:'new-password-12345'},configured)).status,400);
  assert.equal((await req('/api/password','POST',{currentPassword:pass,newPassword:'new-password-12345'},configured)).status,200);
  assert.equal((await req('/api/me','GET',{},configured)).status,401);
  assert.equal((await req('/api/login','POST',{username:'member',password:'new-password-12345'})).status,200);
  // The machine token writes only aggregate status; no account or read access.
  assert.equal((await req('/api/server-status')).status,401);
  assert.equal((await req('/api/server-status/key','POST',{},(await req('/api/login','POST',{username:'member',password:'new-password-12345'})).cookie)).status,403);
  const key=(await req('/api/server-status/key','POST',{},c)).data.token;
  assert.equal(key.length,43);
  const heartbeat=async (token,data)=>fetch(base+'/api/server-status/heartbeat',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+token},body:JSON.stringify(data)});
  assert.equal((await heartbeat('x'.repeat(43),{players:2,capacity:32})).status,401);
  assert.equal((await heartbeat(key,{players:33,capacity:32})).status,400);
  assert.equal((await heartbeat(key,{players:2,capacity:32})).status,200);
  assert.equal((await heartbeat(key,{players:3,capacity:32})).status,429);
  const status=(await req('/api/server-status','GET',{},c)).data;
  assert.equal(status.online,true);assert.equal(status.players,2);assert.equal(status.capacity,32);
  assert.equal(status.token,undefined);
  // UCP-only credentials and sessions never grant an ACP capability.
  assert.equal((await register('regular')).status,201);
  const regular=(await req('/api/requests','GET',{},c)).data.requests.find(x=>x.username==='regular').id;
  assert.equal((await req('/api/requests/'+regular,'PATCH',{action:'approve',role:'Felhasználó'},c)).status,200);
  assert.equal((await register('regular')).status,409);
  const reg=(await login('regular')).cookie;
  assert.ok(reg);
  assert.equal((await req('/api/me','GET',{},reg)).data.canACP,false);
  assert.equal((await req('/api/me','GET',{},reg)).data.user.role,'Felhasználó');
  assert.equal((await req('/ucp','GET',{},reg)).status,200);
  assert.equal((await req('/acp','GET',{},reg)).status,303);
  assert.equal((await req('/panel','GET',{},reg)).status,303);
  for(const endpoint of ['/api/overview','/api/users','/api/audit','/api/requests','/api/permissions']){
    assert.equal((await req(endpoint,'GET',{},reg)).status,403);
  }
  assert.equal((await req('/api/server-status/key','POST',{},reg)).status,403);
  const uc=(await req('/api/ucp','GET',{},reg)).data;
  assert.equal(uc.user.username,'regular');assert.equal(uc.charactersConnected,false);assert.equal(uc.user.password_hash,undefined);
  assert.equal((await req('/api/users','GET',{},c)).data.users.find(x=>x.id===regular).role,'Felhasználó');
  assert.equal((await req('/api/users/'+regular,'PATCH',{action:'role',role:'Admin 1'},c)).status,200);
  assert.equal((await req('/api/me','GET',{},reg)).status,401);
  const staff=(await login('regular')).cookie;assert.equal((await req('/api/me','GET',{},staff)).data.canACP,true);
  assert.equal((await req('/api/users/'+regular,'PATCH',{action:'role',role:'Felhasználó'},c)).status,200);
  assert.equal((await req('/api/me','GET',{},staff)).status,401);
  const member2=(await login('regular')).cookie;assert.equal((await req('/api/me','GET',{},member2)).data.canACP,false);
  assert.equal((await req('/api/password','POST',{currentPassword:pass,newPassword:'regular-new-password'},member2)).status,200);
  assert.equal((await req('/api/me','GET',{},member2)).status,401);
  assert.equal((await req('/api/login','POST',{username:'regular',password:'regular-new-password'})).status,200);
  await stop();await boot();
  assert.equal((await req('/api/server-status','GET',{},c)).data.players,2);
  assert.equal((await req('/api/server-status/key','DELETE',{},c)).status,200);
  assert.equal((await heartbeat(key,{players:2,capacity:32})).status,401);
  assert.equal((await req('/api/server-status','GET',{},c)).data.configured,false);
  assert.equal((await req('/api/me','GET',{},c)).status,200);
  assert.deepEqual((await req('/api/permissions','GET',{},c)).data.matrix['Admin 1'],['audit.view']);
  assert.equal((await req('/api/users','GET',{},c)).data.users.find(x=>x.id===member).role,'Admin 1');
  assert.ok((await req('/api/audit','GET',{},c)).data.entries.some(x=>x.action==='Regisztráció elutasítása'));
  assert.equal((await req('/api/logout','POST',{},c)).status,200);
  assert.equal((await req('/api/me','GET',{},c)).status,401);

});
