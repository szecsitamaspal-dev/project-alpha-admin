const http=require('node:http');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {promisify}=require('node:util');
const {openDB}=require('./db');
const scrypt=promisify(crypto.scrypt);
const ROLES=['Tulajdonos','Fejlesztő','Contributor','Director','Szuperadmin','Főadmin','Admin 5','Admin 4','Admin 3','Admin 2','Admin 1'];
const assignable=ROLES.slice(1);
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
        if(p==='/api/me'&&method==='GET')return {user:safe(u),roles:ROLES,canAudit:ROLES.indexOf(u.role)<=4};
        if(p==='/api/logout'&&method==='POST'){
          await q('DELETE FROM sessions WHERE token_hash=?',[hash(tokenOf(req))]);await audit(q,u.username,'Kijelentkezés','');return {ok:true};
        }
        if(p==='/api/users'&&method==='GET'){
          const rows=await q("SELECT id,username,role,status,created_at FROM accounts WHERE status IN ('active','disabled') ORDER BY created_at");
          return {users:rows.map(safe)};
        }
        if(p==='/api/requests'&&method==='GET'){
          owner(u);return {requests:(await q("SELECT id,username,status,created_at FROM accounts WHERE status IN ('pending','rejected') ORDER BY created_at DESC")).map(safe)};
        }
        if(p==='/api/audit'&&method==='GET'){
          if(ROLES.indexOf(u.role)>4)fail(403,'Nincs jogosultságod.');
          const sql='SELECT actor,action,target,created_at FROM audit';
          return {entries:await q(u.role==='Tulajdonos'?sql+' ORDER BY created_at DESC LIMIT 200':sql+" WHERE action NOT IN ('Regisztrációs kérelem','Regisztráció elutasítása') ORDER BY created_at DESC LIMIT 200")};
        }
        const m=p.match(/^\/api\/(requests|users)\/([a-f0-9-]{36})$/);
        if(m&&method==='PATCH'){
          owner(u);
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
            if(b.action==='role'&&assignable.includes(b.role)){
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
      if(p==='/api/logout')setCookie(res,'',0);
      return json(res,200,result);
    }catch(e){if(!e.status)console.error('Szerverhiba:',e.code||e.name);if(!res.headersSent)json(res,e.status||500,{error:e.status?e.message:'Belső szerverhiba.'});else res.end()}
  });
  server.requestTimeout=15000;server.headersTimeout=10000;
  server.listen(port,prod?'0.0.0.0':'127.0.0.1',()=>console.log('Project-Alpha: '+origin));
  for(const signal of ['SIGINT','SIGTERM'])process.on(signal,()=>server.close(async()=>{await db.close();process.exit(0)}));
}
start().catch(e=>{console.error(e.message);process.exit(1)});
