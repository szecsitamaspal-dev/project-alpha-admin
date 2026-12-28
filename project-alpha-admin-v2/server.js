const http=require('node:http');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {promisify}=require('node:util');
const {openDB}=require('./db');
const scrypt=promisify(crypto.scrypt);
const ROLES=['Tulajdonos','Fejlesztő','Contributor','Director','Szuperadmin','Főadmin','Admin 5','Admin 4','Admin 3','Admin 2','Admin 1'];
const assignable=ROLES.slice(1);
const PERMISSIONS=[
  {id:'users.view',label:'Felhasználók megtekintése',description:'A jóváhagyott és letiltott fiókok listája.'},
  {id:'audit.view',label:'Admin napló megtekintése',description:'Az adminisztrációs műveletek naplója.'},
  {id:'users.role',label:'Rang módosítása',description:'Csak saját rangnál alacsonyabb fiókok és rangok.'},
  {id:'users.status',label:'Fiók letiltása és aktiválása',description:'Kizárólag saját rangnál alacsonyabb fiókok.'}
];
const ALL_PERMISSIONS=PERMISSIONS.map(p=>p.id);
const defaultPermissions=role=>role==='Tulajdonos'?ALL_PERMISSIONS:ROLES.indexOf(role)<=4?['users.view','audit.view']:['users.view'];
const lower=(actor,target)=>ROLES.indexOf(target)>ROLES.indexOf(actor);
async function permissionsFor(q,role){
  if(role==='Tulajdonos')return [...ALL_PERMISSIONS];
  const row=(await q('SELECT permissions FROM role_permissions WHERE role=?',[role]))[0];
  return row?JSON.parse(row.permissions).filter(p=>ALL_PERMISSIONS.includes(p)):defaultPermissions(role);
}
const requirePermission=(perms,key)=>{if(!perms.includes(key))fail(403,'Nincs jogosultságod ehhez a művelethez.')};

const prod=process.env.NODE_ENV==='production'||!!process.env.RENDER;
const port=Number(process.env.PORT||3000);
const origin=new URL(process.env.APP_ORIGIN||process.env.RENDER_EXTERNAL_URL||'http://localhost:'+port).origin;
if(prod&&!origin.startsWith('https://')) throw Error('Éles üzemben HTTPS APP_ORIGIN szükséges.');
const cookieName=prod?'__Host-pa_session':'pa_session';
const random=()=>crypto.randomBytes(32).toString('base64url');
const hash=t=>crypto.createHash('sha256').update(t).digest('hex');
const now=()=>new Date().toISOString();
const id=()=>crypto.randomUUID();
const cleanName=v=>typeof v==='string'?v.trim().toLowerCase():'';
const validName=v=>/^[a-z0-9_-]{3,24}$/.test(v);
const validPass=v=>typeof v==='string'&&v.length>=12&&Buffer.byteLength(v)<=256;
async function passwordHash(pass,salt=crypto.randomBytes(16).toString('hex')){
  const key=await scrypt(pass,salt,64,{N:32768,r:8,p:1,maxmem:64*1024*1024});
  return salt+':'+key.toString('hex');
}
async function verify(pass,stored){
  const [salt,key]=stored.split(':');
  const actual=(await passwordHash(pass,salt)).split(':')[1];
  return crypto.timingSafeEqual(Buffer.from(actual,'hex'),Buffer.from(key,'hex'));
}
class HttpError extends Error{constructor(status,message){super(message);this.status=status;}}
const fail=(s,m)=>{throw new HttpError(s,m)};
const safe=u=>({id:u.id,username:u.username,role:u.role,status:u.status,created_at:u.created_at});
const audit=(q,actor,action,target)=>q('INSERT INTO audit(id,actor,action,target,created_at) VALUES(?,?,?,?,?)',[id(),actor,action,target,now()]);
function json(res,status,body){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify(body))}
function tokenOf(req){
  const raw=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(cookieName+'='));
  const t=raw?.slice(cookieName.length+1)||'';
  return /^[\w-]{43}$/.test(t)?t:null;
}
function setCookie(res,t,age){res.setHeader('Set-Cookie',cookieName+'='+t+'; HttpOnly; SameSite=Strict; Path=/; Max-Age='+age+(prod?'; Secure':''))}
function protect(req){
  if(req.headers.origin!==origin||req.headers['sec-fetch-site']==='cross-site'||req.headers['x-pa-request']!=='1') fail(403,'Érvénytelen kérés.');
  if(!(req.headers['content-type']||'').toLowerCase().startsWith('application/json')) fail(415,'JSON kérés szükséges.');
}
async function body(req){
  let bytes=0, chunks=[];
  for await(const c of req){bytes+=c.length;if(bytes>8192)fail(413,'Túl nagy kérés.');chunks.push(c)}
  try{const b=JSON.parse(Buffer.concat(chunks).toString());if(!b||typeof b!=='object'||Array.isArray(b))throw Error();return b}catch{fail(400,'Érvénytelen adatok.')}
}
const buckets=new Map();
function limit(key,cap,ms){
  const t=Date.now();
  if(buckets.size>5000){for(const [k,v] of buckets)if(v.until<t)buckets.delete(k);if(buckets.size>5000&&!buckets.has(key))fail(429,'Túl sok kérés.')}
  let b=buckets.get(key);if(!b||b.until<t){b={until:t+ms,count:0};buckets.set(key,b)}
  if(++b.count>cap)fail(429,'Túl sok próbálkozás. Próbáld később.');
}
let hashInFlight=0;
async function limitedHash(fn){
  if(hashInFlight>=3) fail(429,'A rendszer foglalt. Próbáld újra később.');
  hashInFlight++;try{return await fn()}finally{hashInFlight--}
}
const staticFiles={'/':'login.html','/register.html':'register.html','/style.css':'style.css','/app.js':'app.js','/login.js':'login.js','/register.js':'register.js'};
function sendFile(res,file){
  const types={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8'};
  res.writeHead(200,{'Content-Type':types[path.extname(file)]});res.end(fs.readFileSync(path.join(__dirname,'public',file)));
}
async function start(){
  const db=await openDB();
  // Additive migration: the accounts, sessions and audit tables are untouched.
  await db.tx(q=>q('CREATE TABLE IF NOT EXISTS role_permissions (role TEXT PRIMARY KEY, permissions TEXT NOT NULL)'));

  await db.tx(q=>q('CREATE TABLE IF NOT EXISTS server_status (id INTEGER PRIMARY KEY CHECK(id=1), token_hash TEXT NOT NULL, players INTEGER, capacity INTEGER, seen_at BIGINT)'));
  const serverSnapshot=async q=>{
    const row=(await q('SELECT players,capacity,seen_at FROM server_status WHERE id=1'))[0];
    const last=row?.seen_at==null?null:Number(row.seen_at);
    return {configured:!!row,lastSeen:last,online:last!==null&&Date.now()-last<180000,players:last!==null&&Date.now()-last<180000?Number(row.players):null,capacity:last!==null&&Date.now()-last<180000?Number(row.capacity):null};
  };

  const existing=await db.tx(async q=>(await q("SELECT id FROM accounts WHERE role='Tulajdonos'"))[0]);
  if(!existing){
    const username=cleanName(process.env.OWNER_USERNAME), pass=process.env.OWNER_PASSWORD;
    if(!validName(username)||!validPass(pass)||pass==='ChangeThisPassword123!')throw Error('Első indításhoz saját OWNER_USERNAME és legalább 12 karakteres OWNER_PASSWORD kell.');
    const p=await passwordHash(pass);
    await db.tx(async q=>{
      if((await q("SELECT id FROM accounts WHERE role='Tulajdonos'")).length)return;
      await q('INSERT INTO accounts VALUES(?,?,?,?,?,?)',[id(),username,p,'Tulajdonos','active',now()]);
      await audit(q,'system','Tulajdonosi fiók létrehozása',username);
    });
  }
  // Owner recovery is only initiated via the authenticated hosting control plane.
  // Never expose a web reset endpoint or persist the temporary plaintext password.
  await db.tx(q=>q('CREATE TABLE IF NOT EXISTS owner_reset_events (reset_id TEXT PRIMARY KEY, created_at TEXT NOT NULL)'));
  const resetId=process.env.OWNER_RESET_ID;
  const resetPassword=process.env.OWNER_RESET_PASSWORD;
  if(resetId||resetPassword){
    if(!resetId||!/^[a-zA-Z0-9_-]{8,100}$/.test(resetId)||!validPass(resetPassword)||resetPassword==='ChangeThisPassword123!'){
      console.warn('Tulajdonosi visszaállítás kihagyva: hiányos vagy érvénytelen beállítás.');
    }else{
      await db.tx(async q=>{
        if((await q('SELECT reset_id FROM owner_reset_events WHERE reset_id=?',[resetId])).length)return;
        const account=(await q("SELECT id,username FROM accounts WHERE role='Tulajdonos' AND status='active'"))[0];
        if(!account||!existing||account.id!==existing.id||account.username!==cleanName(process.env.OWNER_USERNAME)){
          console.warn('Tulajdonosi visszaállítás kihagyva: a meglévő tulajdonosi fiók nem egyezik.');
          return;
        }
        await q('UPDATE accounts SET password_hash=? WHERE id=?',[await passwordHash(resetPassword),account.id]);
        await q('DELETE FROM sessions WHERE account_id=?',[account.id]);
        await q('INSERT INTO owner_reset_events(reset_id,created_at) VALUES(?,?)',[resetId,now()]);
        await audit(q,'system','Tulajdonosi jelszó visszaállítása',account.username);
        console.log('Tulajdonosi jelszó visszaállítva. Távolítsd el az OWNER_RESET_ID és OWNER_RESET_PASSWORD változókat.');
      });
    }
  }
  delete process.env.OWNER_RESET_PASSWORD;
  const dummy=await passwordHash(random());
  async function authenticated(q,req){
    const token=tokenOf(req);if(!token)fail(401,'Bejelentkezés szükséges.');
    const user=(await q("SELECT a.* FROM accounts a JOIN sessions s ON s.account_id=a.id WHERE s.token_hash=? AND s.expires_at>? AND a.status='active'",[hash(token),Date.now()]))[0];
    if(!user)fail(401,'Bejelentkezés szükséges.');return user;
  }
  const owner=u=>{if(u.role!=='Tulajdonos')fail(403,'Csak a Tulajdonos jogosult erre.')};
  const server=http.createServer(async(req,res)=>{
    res.setHeader('Cache-Control','no-store');
    res.setHeader('X-Content-Type-Options','nosniff');
    res.setHeader('X-Frame-Options','DENY');
    res.setHeader('Referrer-Policy','no-referrer');
    res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');
    res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
    if(prod)res.setHeader('Strict-Transport-Security','max-age=31536000');
    try{
      const url=new URL(req.url,origin), p=url.pathname, method=req.method;
      if(p==='/health'&&method==='GET'){await db.tx(q=>q('SELECT 1'));return json(res,200,{ok:true})}
      if(method==='GET'&&staticFiles[p])return sendFile(res,staticFiles[p]);
      if(p==='/panel'&&method==='GET'){
        try{await db.tx(q=>authenticated(q,req))}catch(e){if(e.status===401){res.writeHead(303,{Location:'/'});return res.end()}throw e}
        return sendFile(res,'panel.html');
      }
      if(!p.startsWith('/api/'))fail(404,'Nem található.');
      const ip=req.socket.remoteAddress||'unknown'; // Do not trust client-provided forwarding headers.
      // A separate, narrowly scoped machine-to-machine endpoint: no session or account access.
      if(p==='/api/server-status/heartbeat'&&method==='POST'){
        limit('heartbeat-ip:'+ip,120,60000);
        const t=/^Bearer ([A-Za-z0-9_-]{43})$/.exec(req.headers.authorization||'')?.[1];
        if(!t)fail(401,'Érvénytelen kapcsolati kulcs.');
        if(!(req.headers['content-type']||'').toLowerCase().startsWith('application/json'))fail(415,'JSON kérés szükséges.');
        const b=await body(req);
        if(!Number.isInteger(b.players)||!Number.isInteger(b.capacity)||b.players<0||b.capacity<1||b.capacity>10000||b.players>b.capacity)fail(400,'Érvénytelen játékosszám.');
        await db.tx(async q=>{
          const row=(await q('SELECT token_hash,seen_at FROM server_status WHERE id=1'))[0];
          if(!row||!crypto.timingSafeEqual(Buffer.from(row.token_hash,'hex'),Buffer.from(hash(t),'hex')))fail(401,'Érvénytelen kapcsolati kulcs.');
          if(row.seen_at!==null&&Date.now()-Number(row.seen_at)<10000)fail(429,'Túl gyakori frissítés.');
          await q('UPDATE server_status SET players=?,capacity=?,seen_at=? WHERE id=1',[b.players,b.capacity,Date.now()]);
        });
        return json(res,200,{ok:true});
      }
      if(method!=='GET')protect(req);
      if(method==='POST'&&(p==='/api/login'||p==='/api/register')){
        const b=await body(req), username=cleanName(b.username);
        limit(p+':ip:'+ip, p.endsWith('login')?60:25,15*60*1000);
        if(validName(username))limit(p+':name:'+username,8,15*60*1000);
        if(p==='/api/register'){
          if(!validName(username)||!validPass(b.password))fail(400,'Felhasználónév: 3–24 angol betű, szám, _ vagy -. Jelszó: legalább 12 karakter, legfeljebb 256 bájt.');
          const ph=await limitedHash(()=>passwordHash(b.password));
          await db.tx(async q=>{
            if((await q('SELECT id FROM accounts WHERE username=?',[username])).length)fail(409,'Ez a felhasználónév már foglalt.');
            await q('INSERT INTO accounts VALUES(?,?,?,?,?,?)',[id(),username,ph,null,'pending',now()]);
            await audit(q,username,'Regisztrációs kérelem','');
          });
          return json(res,201,{status:'pending'});
        }
        const user=validName(username)?await db.tx(async q=>(await q('SELECT * FROM accounts WHERE username=?',[username]))[0]):null;
        const ok=typeof b.password==='string'&&Buffer.byteLength(b.password)<=256&&await limitedHash(()=>verify(b.password,user?.password_hash||dummy));
        if(!user||!ok)fail(401,'Hibás felhasználónév vagy jelszó.');
        const session=random();
        await db.tx(async q=>{
          const fresh=(await q('SELECT * FROM accounts WHERE id=?',[user.id]))[0];
          if(!fresh||fresh.password_hash!==user.password_hash)fail(401,'Sikertelen bejelentkezés.');
          if(fresh.status!=='active')fail(403,({pending:'A fiókod még jóváhagyásra vár.',rejected:'A regisztrációdat elutasították.',disabled:'A fiókod le van tiltva.'})[fresh.status]);
          await q('DELETE FROM sessions WHERE expires_at<=?',[Date.now()]);
          const old=tokenOf(req);if(old)await q('DELETE FROM sessions WHERE token_hash=?',[hash(old)]);
          await q('INSERT INTO sessions VALUES(?,?,?)',[hash(session),fresh.id,Date.now()+8*3600000]);
          await audit(q,fresh.username,'Bejelentkezés','');
        });
        setCookie(res,session,28800);return json(res,200,{ok:true});
      }
      const b=method==='GET'?{}:await body(req);
      const result=await db.tx(async q=>{
        const u=await authenticated(q,req);
        const permissions=await permissionsFor(q,u.role);
        if(p==='/api/me'&&method==='GET')return {user:safe(u),roles:ROLES,permissions,canAudit:permissions.includes('audit.view')};
        if(p==='/api/server-status'&&method==='GET')return serverSnapshot(q);
        if(p==='/api/server-status/key'&&method==='POST'){
          owner(u);limit('status-key:'+u.id,5,60000);
          const token=random();
          await q('INSERT INTO server_status(id,token_hash,players,capacity,seen_at) VALUES(1,?,NULL,NULL,NULL) ON CONFLICT(id) DO UPDATE SET token_hash=excluded.token_hash,players=NULL,capacity=NULL,seen_at=NULL',[hash(token)]);
          await audit(q,u.username,'Szerver kapcsolati kulcs létrehozása','');
          return {token};
        }
        if(p==='/api/server-status/key'&&method==='DELETE'){
          owner(u);
          await q('DELETE FROM server_status WHERE id=1');
          await audit(q,u.username,'Szerverkapcsolat bontása','');
          return {ok:true};
        }
        if(p==='/api/overview'&&method==='GET'){
          const result={user:safe(u),permissions,counts:null,pending:null};
          if(permissions.includes('users.view')){
            const rows=await q("SELECT status, COUNT(*) AS count FROM accounts WHERE status IN ('active','disabled') GROUP BY status");
            result.counts={active:0,disabled:0};
            for(const r of rows)result.counts[r.status]=Number(r.count);
            const ranks=await q("SELECT role, COUNT(*) AS count FROM accounts WHERE status='active' GROUP BY role");
            result.ranks=ROLES.map(role=>({role,count:Number(ranks.find(r=>r.role===role)?.count||0)}));
          }
          if(u.role==='Tulajdonos') result.pending=Number((await q("SELECT COUNT(*) AS count FROM accounts WHERE status='pending'"))[0].count);
          return result;
        }
        if(p==='/api/permissions'&&method==='GET'){
          owner(u);const matrix={};for(const role of ROLES)matrix[role]=await permissionsFor(q,role);
          return {catalog:PERMISSIONS,roles:ROLES,matrix};
        }
        if(p==='/api/permissions'&&method==='PATCH'){
          owner(u);
          if(!assignable.includes(b.role)||!Array.isArray(b.permissions)||b.permissions.some(value=>!ALL_PERMISSIONS.includes(value)))fail(400,'Érvénytelen rang vagy jogosultság.');
          const values=ALL_PERMISSIONS.filter(key=>b.permissions.includes(key));
          if((values.includes('users.role')||values.includes('users.status'))&&!values.includes('users.view'))fail(400,'Felhasználókezeléshez a lista megtekintése is szükséges.');
          await q('INSERT INTO role_permissions(role,permissions) VALUES(?,?) ON CONFLICT(role) DO UPDATE SET permissions=excluded.permissions',[b.role,JSON.stringify(values)]);
          await audit(q,u.username,'Jogosultság módosítása',b.role+' · '+(values.join(', ')||'Nincs'));
          return {ok:true,permissions:values};
        }
        if(p==='/api/password'&&method==='POST'){
          limit('password:'+u.id,6,15*60*1000);
          if(typeof b.currentPassword!=='string'||Buffer.byteLength(b.currentPassword)>256||!validPass(b.newPassword))fail(400,'Az új jelszó legalább 12 karakter legyen.');
          if(!await limitedHash(()=>verify(b.currentPassword,u.password_hash)))fail(400,'A jelenlegi jelszó hibás.');
          if(b.currentPassword===b.newPassword)fail(400,'Válassz eltérő jelszót.');
          await q('UPDATE accounts SET password_hash=? WHERE id=?',[await limitedHash(()=>passwordHash(b.newPassword)),u.id]);
          await q('DELETE FROM sessions WHERE account_id=?',[u.id]);
          await audit(q,u.username,'Jelszó módosítása','');
          return {ok:true};
        }
        if(p==='/api/logout'&&method==='POST'){
          await q('DELETE FROM sessions WHERE token_hash=?',[hash(tokenOf(req))]);await audit(q,u.username,'Kijelentkezés','');return {ok:true};
        }
        if(p==='/api/users'&&method==='GET'){
          requirePermission(permissions,'users.view');
          const rows=await q("SELECT id,username,role,status,created_at FROM accounts WHERE status IN ('active','disabled') ORDER BY created_at");
          return {users:rows.map(safe)};
        }
        if(p==='/api/requests'&&method==='GET'){
          owner(u);return {requests:(await q("SELECT id,username,status,created_at FROM accounts WHERE status IN ('pending','rejected') ORDER BY created_at DESC")).map(safe)};
        }
        if(p==='/api/audit'&&method==='GET'){
          requirePermission(permissions,'audit.view');
          const sql='SELECT actor,action,target,created_at FROM audit';
          return {entries:await q(u.role==='Tulajdonos'?sql+' ORDER BY created_at DESC LIMIT 200':sql+" WHERE action NOT IN ('Regisztrációs kérelem','Regisztráció elutasítása') ORDER BY created_at DESC LIMIT 200")};
        }
        const m=p.match(/^\/api\/(requests|users)\/([a-f0-9-]{36})$/);
        if(m&&method==='PATCH'){
          if(m[1]==='requests')owner(u);
          else{
            requirePermission(permissions,'users.view');
            requirePermission(permissions,b.action==='role'?'users.role':'users.status');
          }
          const target=(await q('SELECT * FROM accounts WHERE id=?',[m[2]]))[0];
          if(!target)fail(404,'Nem található.');
          if(target.role==='Tulajdonos'||target.id===u.id)fail(403,'A Tulajdonos fiókja védett.');
          if(m[1]==='requests'){
            if(target.status!=='pending')fail(409,'A kérelmet már elbírálták.');
            if(b.action==='approve'&&assignable.includes(b.role)){
              await q("UPDATE accounts SET status='active',role=? WHERE id=?",[b.role,target.id]);
              await audit(q,u.username,'Regisztráció jóváhagyása',target.username+' · '+b.role);
            }else if(b.action==='reject'){
              await q("UPDATE accounts SET status='rejected',role=NULL WHERE id=?",[target.id]);
              await audit(q,u.username,'Regisztráció elutasítása',target.username);
            }else fail(400,'Érvénytelen művelet vagy rang.');
          }else{
            if(!['active','disabled'].includes(target.status))fail(409,'A fiókot először jóvá kell hagyni.');
            if(!lower(u.role,target.role))fail(403,'Csak a saját rangodnál alacsonyabb fiókot módosíthatod.');
            if(b.action==='role'&&assignable.includes(b.role)){
              if(!lower(u.role,b.role))fail(403,'Csak saját rangodnál alacsonyabb rangot adhatsz.');
              if(u.role!=='Tulajdonos'&&(await permissionsFor(q,b.role)).some(key=>!permissions.includes(key)))fail(403,'Nem adhatsz olyan jogosultságot, amellyel nem rendelkezel.');
              await q('UPDATE accounts SET role=? WHERE id=?',[b.role,target.id]);
              await audit(q,u.username,'Rangmódosítás',target.username+' · '+target.role+' → '+b.role);
            }else if(b.action==='disable'||b.action==='enable'){
              await q('UPDATE accounts SET status=? WHERE id=?',[b.action==='disable'?'disabled':'active',target.id]);
              await audit(q,u.username,b.action==='disable'?'Fiók letiltása':'Fiók aktiválása',target.username);
            }else fail(400,'Érvénytelen művelet vagy rang.');
            await q('DELETE FROM sessions WHERE account_id=?',[target.id]);
          }
          return {ok:true};
        }
        fail(404,'Nem található.');
      });
      if(p==='/api/logout'||p==='/api/password')setCookie(res,'',0);
      return json(res,200,result);
    }catch(e){if(!e.status)console.error('Szerverhiba:',e.code||e.name);if(!res.headersSent)json(res,e.status||500,{error:e.status?e.message:'Belső szerverhiba.'});else res.end()}
  });
  server.requestTimeout=15000;server.headersTimeout=10000;
  server.listen(port,prod?'0.0.0.0':'127.0.0.1',()=>console.log('Project-Alpha: '+origin));
  for(const signal of ['SIGINT','SIGTERM'])process.on(signal,()=>server.close(async()=>{await db.close();process.exit(0)}));
}
start().catch(e=>{console.error(e.message);process.exit(1)});
