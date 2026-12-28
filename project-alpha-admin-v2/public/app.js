const $=s=>document.querySelector(s);
let currentUser,roles=[],permissions=[],activePage='dashboard',toastTimer,usersCache=[],permissionData=null,editedRole=null;
const can=k=>permissions.includes(k);
const isOwner=()=>currentUser.role==='Tulajdonos';
const USER_ROLE='Felhasználó';
let isUCP=location.pathname==='/ucp',canACP=false;
const lower=r=>[...roles,USER_ROLE].indexOf(r)>roles.indexOf(currentUser.role);
const permNames={'users.view':'Felhasználók megtekintése','audit.view':'Admin napló','users.role':'Rang módosítása','users.status':'Fiókhozzáférés kezelése'};
const titles={ucpHome:'Áttekintés',characters:'Karaktereim',statistics:'Saját statisztikák',dashboard:'Áttekintés',users:'Felhasználók',requests:'Regisztrációs kérelmek',audit:'Admin napló',permissions:'Rangok és jogosultságok',profile:'Fiókbeállítások'};
const statuses={active:'AKTÍV',disabled:'LETILTVA',pending:'FÜGGŐBEN',rejected:'ELUTASÍTVA'};
const fmt=t=>new Date(t).toLocaleString('hu-HU');
function node(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e}
async function api(url,method='GET',data={}){
  const opts={method,cache:'no-store'};
  if(method!=='GET'){opts.headers={'Content-Type':'application/json','X-PA-Request':'1'};opts.body=JSON.stringify(data)}
  const r=await fetch(url,opts),d=await r.json();
  if(r.status===401){location.replace('/');throw Error('A munkamenet lejárt.')}
  if(!r.ok)throw Error(d.error||'Hiba történt.');return d;
}
function toast(msg){const e=$('#toast');e.textContent=msg;e.setAttribute('role','status');e.classList.add('show');clearTimeout(toastTimer);toastTimer=setTimeout(()=>e.classList.remove('show'),4000)}
function button(text,style,fn){const b=node('button',text,'action '+style);b.type='button';b.onclick=async()=>{b.disabled=true;try{await fn()}catch(e){toast(e.message)}finally{b.disabled=false}};return b}
function roleSelect(value=USER_ROLE,restricted=false){const s=node('select');s.setAttribute('aria-label','Rang');[USER_ROLE,...roles].filter(r=>r!=='Tulajdonos'&&(!restricted||lower(r))).forEach(r=>{const o=node('option',r);o.value=r;o.selected=r===value;s.append(o)});return s}
function cell(row,text){const td=node('td',text);row.append(td);return td}
function statusCell(row,s){cell(row).append(node('span',statuses[s]||s,'pill '+(s==='active'?'':s==='pending'?'pending':'off')))}
function empty(body,cols,msg){const row=node('tr'),td=cell(row,msg);td.colSpan=cols;body.append(row)}
function updateBadge(n){const badge=$('#requestBadge');badge.textContent=n;badge.classList.toggle('hidden',!n)}
const chartStates=new WeakMap();
function updateStatusChart(container,d){
  if(!container)return;
  let state=chartStates.get(container);
  if(!state){
    const wrapper=node('section',undefined,'status-chart');
    const header=node('div',undefined,'status-chart-header');
    const title=node('div');title.append(node('h4','Játékosszám'),node('small','Elmúlt 60 perc','muted'));
    const legend=node('div',undefined,'status-chart-legend');
    legend.append(node('span','Online játékosok','chart-online'),node('span','Férőhely','chart-capacity'));
    header.append(title,legend);
    const plot=node('div',undefined,'status-chart-plot'),canvas=node('canvas');
    canvas.setAttribute('role','img');plot.append(canvas);
    const detail=node('div',undefined,'status-chart-foot muted');
    wrapper.append(header,plot,detail);container.append(wrapper);
    state={wrapper,canvas,plot,detail,data:d};
    chartStates.set(container,state);
    state.observer=new ResizeObserver(()=>paintStatusChart(state));
    state.observer.observe(plot);
  }
  state.data=d;paintStatusChart(state);
}
function paintStatusChart(state){
  const {canvas,plot,detail,data:d}=state;
  const w=Math.round(plot.clientWidth),h=w<440?176:216;
  if(w<90)return;
  const ratio=Math.min(2,window.devicePixelRatio||1);
  canvas.width=w*ratio;canvas.height=h*ratio;
  const c=canvas.getContext('2d');c.scale(ratio,ratio);
  const end=Number(d.asOf)||Date.now(),start=end-3600000;
  let points=Array.isArray(d.history)?d.history.filter(p=>Number.isFinite(p.time)&&p.time>=start&&p.time<=end&&Number.isFinite(p.players)&&Number.isFinite(p.capacity)):[];
  if(!points.length&&d.online&&d.lastSeen&&d.lastSeen>=start)points=[{time:d.lastSeen,players:d.players,capacity:d.capacity}];
  points.sort((a,b)=>a.time-b.time);
  const rawMax=Math.max(1,...points.map(p=>p.capacity));
  const step=Math.max(1,Math.ceil(rawMax/4)),max=step*4;
  const left=w<360?31:39,right=10,top=10,bottom=h-27,pw=w-left-right,ph=bottom-top;
  const X=t=>left+(t-start)/3600000*pw,Y=v=>bottom-v/max*ph;
  c.font='11px system-ui, sans-serif';c.lineWidth=1;c.textBaseline='middle';
  for(let i=0;i<=4;i++){
    const v=i*step,y=Y(v);c.strokeStyle='rgba(185,168,139,.16)';c.beginPath();c.moveTo(left,y);c.lineTo(w-right,y);c.stroke();
    c.fillStyle='#a4a3ab';c.textAlign='right';c.fillText(String(v),left-7,y);
  }
  const timeFmt=new Intl.DateTimeFormat('hu-HU',{hour:'2-digit',minute:'2-digit'});
  for(let i=0;i<=4;i++){
    if(w<350&&i%2)continue;
    const t=start+900000*i,x=X(t);c.fillStyle='#a4a3ab';c.textAlign=i===0?'left':i===4?'right':'center';c.fillText(timeFmt.format(t),x,bottom+15);
  }
  if(!points.length){
    c.fillStyle='#c2bdaf';c.font='12px system-ui,sans-serif';c.textAlign='center';c.fillText('Még nincs állapotadat',left+pw/2,top+ph/2);
    detail.textContent='Az első szerverjelzés után megjelenik az adat.';
    canvas.setAttribute('aria-label','Játékosszám diagram, még nincs adat.');return;
  }
  // Missing heartbeats remain gaps rather than invented zero values.
  const groups=[];let group=[];
  for(const p of points){if(group.length&&p.time-group[group.length-1].time>180000){groups.push(group);group=[]}group.push(p)}
  if(group.length)groups.push(group);
  const draw=(key,color,fill,dashed)=>{
    for(const g of groups){
      if(fill&&g.length>1){
        const gradient=c.createLinearGradient(0,top,0,bottom);gradient.addColorStop(0,'rgba(226,177,89,.30)');gradient.addColorStop(1,'rgba(226,177,89,.02)');
        c.beginPath();c.moveTo(X(g[0].time),bottom);
        for(const p of g)c.lineTo(X(p.time),Y(p[key]));
        c.lineTo(X(g[g.length-1].time),bottom);c.closePath();c.fillStyle=gradient;c.fill();
      }
      c.beginPath();c.strokeStyle=color;c.lineWidth=2;c.lineJoin='round';c.lineCap='round';c.setLineDash(dashed?[5,4]:[]);
      g.forEach((p,i)=>{if(i)c.lineTo(X(p.time),Y(p[key]));else c.moveTo(X(p.time),Y(p[key]))});c.stroke();c.setLineDash([]);
      if(g.length===1){c.beginPath();c.arc(X(g[0].time),Y(g[0][key]),3,0,Math.PI*2);c.fillStyle=color;c.fill()}
    }
  };
  draw('players','#e7b961',true,false);draw('capacity','#68ccd0',false,true);
  const latest=points[points.length-1];
  detail.textContent=points.length+' mérés · Csúcs: '+Math.max(...points.map(p=>p.players))+' játékos'+(!d.online?' · Nincs friss adat':'');
  canvas.setAttribute('aria-label','Játékosszám az elmúlt 60 percben. Utolsó mérés: '+latest.players+' játékos, '+latest.capacity+' férőhely. '+detail.textContent);
}

let statusPanel, statusKeyBox, statusContent, statusChartHost;
function initServerStatus(){
  if(statusPanel)return;
  statusPanel=node('section',undefined,'panel');
  statusPanel.id='serverStatusPanel';
  const head=node('div',undefined,'panel-head'),title=node('h3','Szerver állapota');
  head.append(title,button('Frissítés','',loadServerStatus));
  statusContent=node('div');statusChartHost=node('div');
  statusPanel.append(head,statusContent,statusChartHost);
  $('#dashboardPage .stats').insertAdjacentElement('afterend',statusPanel);
  if(isOwner()){
    const actions=node('div',undefined,'action-group');
    actions.append(button('Kapcsolati kulcs létrehozása','',async()=>{
      if(!confirm('Új kapcsolati kulcs létrehozása? A korábbi kulcs érvénytelenné válik.'))return;
      const d=await api('/api/server-status/key','POST');
      statusKeyBox.replaceChildren();
      const label=node('label','Egyszer megjelenő kapcsolati kulcs — csak a helyi állapotküldőnek add meg.');
      const input=node('input');input.readOnly=true;input.value=d.token;input.setAttribute('aria-label','Kapcsolati kulcs');
      const copy=button('Másolás','',async()=>{await navigator.clipboard.writeText(input.value);toast('Kulcs másolva.')});
      label.append(input);statusKeyBox.append(label,copy,button('Elrejtés','',async()=>{statusKeyBox.replaceChildren()}));
      await loadServerStatus();
    }),button('Kapcsolat bontása','reject',async()=>{
      if(!confirm('Biztosan bontod az állapotküldő kapcsolatát?'))return;
      await api('/api/server-status/key','DELETE');statusKeyBox.replaceChildren();await loadServerStatus();
    }));
    statusKeyBox=node('div');
    statusPanel.append(actions,statusKeyBox);
  }
}
async function loadServerStatus(){
  initServerStatus();
  const d=await api('/api/server-status');
  const status=node('span',d.online?'ONLINE':!d.configured?'NINCS CSATLAKOZTATVA':d.lastSeen?'NINCS FRISS ADAT':'KAPCSOLATRA VÁR','pill '+(d.online?'':'off'));
  const summary=node('p','Online játékosok: '+(d.online?d.players+' / '+d.capacity:'—'));
  const last=node('p',d.lastSeen?'Utolsó adat: '+fmt(d.lastSeen):'Még nem érkezett állapotadat.','muted');
  statusContent.replaceChildren(status,summary,last);
  updateStatusChart(statusChartHost,d);
}
async function loadDashboard(){
  const d=await api('/api/overview');
  $('#membersStat').classList.toggle('hidden',!d.counts);
  $('#rankPanel').classList.toggle('hidden',!d.counts);
  if(d.counts){
    $('#userCount').textContent=d.counts.active;$('#disabledCount').textContent='Letiltva: '+d.counts.disabled;$('#ucpMemberCount').textContent=' · UCP: '+(d.memberCount??0);
    const bars=$('#rankBars');bars.replaceChildren();const max=Math.max(1,...d.ranks.map(x=>x.count));
    d.ranks.forEach(x=>{const row=node('div',undefined,'rank-row'),bar=node('progress');bar.max=max;bar.value=x.count;bar.setAttribute('aria-label',x.role);row.append(node('span',x.role),bar,node('b',String(x.count)));bars.append(row)});
  }
  $('#pendingStat').classList.toggle('hidden',d.pending===null);
  if(d.pending!==null){$('#dashboardPending').textContent=d.pending;updateBadge(d.pending)}
  const chips=$('#myPermissions');chips.replaceChildren();
  [...d.permissions.map(k=>permNames[k]),...(isOwner()?['Regisztrációk elbírálása','Jogosultságok beállítása']:[])].forEach(k=>chips.append(node('span',k,'role-chip')));
  if(!chips.children.length)chips.append(node('p','Saját fiók elérése','muted'));
  await loadServerStatus();
}
async function loadUsers(){const d=await api('/api/users');usersCache=d.users;renderUsers()}
function renderUsers(){
  const body=$('#usersTable');body.replaceChildren();
  const search=$('#userSearch').value.toLowerCase(),filter=$('#userFilter').value;
  const matching=usersCache.filter(u=>u.username.toLowerCase().includes(search)&&(!filter||u.status===filter));
  matching.forEach(u=>{
    const row=node('tr'),userCell=cell(row),namebox=node('div',undefined,'user-cell');namebox.append(node('div',u.username.slice(0,2).toUpperCase(),'avatar mini'),node('b',u.username));userCell.append(namebox);cell(row).append(node('span',u.role,'role-chip'));statusCell(row,u.status);
    const actions=cell(row),box=node('div',undefined,'action-group');
    if(u.role!=='Tulajdonos'&&u.id!==currentUser.id&&lower(u.role)){
      if(can('users.role')){
        const select=roleSelect(u.role,true);
        box.append(select,button('Mentés','',async()=>{await api('/api/users/'+u.id,'PATCH',{action:'role',role:select.value});toast('Rang mentve.');await loadUsers()}));
      }
      if(can('users.status'))box.append(button(u.status==='active'?'Letiltás':'Aktiválás',u.status==='active'?'reject':'accept',async()=>{if(!confirm(u.username+' – biztosan módosítod a hozzáférést?'))return;await api('/api/users/'+u.id,'PATCH',{action:u.status==='active'?'disable':'enable'});await loadUsers();toast('Hozzáférés frissítve.')}));
    }
    if(box.children.length)actions.append(box);else actions.textContent='—';
    body.append(row);
  });if(!matching.length)empty(body,4,'Nincs találat.');
}
async function loadPermissions(){
  permissionData=await api('/api/permissions');
  const list=$('#roleList');list.replaceChildren();
  permissionData.roles.forEach(role=>{const b=node('button',undefined,'role-item');b.type='button';b.dataset.role=role;b.append(node('span',role),node('small',role==='Tulajdonos'?'Védett':permissionData.matrix[role].length+' / '+permissionData.catalog.length));b.onclick=()=>selectPermissionRole(role);list.append(b)});
  selectPermissionRole(editedRole||'Admin 1');
}
function selectPermissionRole(role){
  editedRole=role;$('#editedRole').textContent=role;
  document.querySelectorAll('.role-item').forEach(b=>b.classList.toggle('selected',b.dataset.role===role));
  const box=$('#permissionOptions');box.replaceChildren();
  for(const p of permissionData.catalog){
    const row=node('label',undefined,'permission-row'),text=node('div');
    text.append(node('b',p.label),node('small',p.description));
    const input=node('input');input.type='checkbox';input.value=p.id;input.checked=permissionData.matrix[role].includes(p.id);input.disabled=role==='Tulajdonos';
    input.onchange=()=>{
      if(input.checked&&(p.id==='users.role'||p.id==='users.status'))box.querySelector('input[value="users.view"]').checked=true;
      if(p.id==='users.view'&&!input.checked)for(const child of box.querySelectorAll('input'))if(['users.role','users.status'].includes(child.value))child.checked=false;
      $('#savePermissions').disabled=false;
    };
    row.append(text,input);box.append(row);
  }
  $('#permissionHint').textContent=role==='Tulajdonos'?'A Tulajdonos minden jogosultsága védett.':'A mentés az adott rang minden tagjára azonnal érvényes.';
  $('#savePermissions').disabled=true;
}
$('#savePermissions').onclick=async()=>{
  const b=$('#savePermissions');b.disabled=true;const role=editedRole;
  try{const values=[...$('#permissionOptions').querySelectorAll('input:checked')].map(i=>i.value);
    await api('/api/permissions','PATCH',{role,permissions:values});toast('Jogosultságok mentve.');await loadPermissions();
  }catch(e){toast(e.message);b.disabled=false}
};
async function loadProfile(){ $('#accountName').textContent=currentUser.username;$('#accountRole').textContent=currentUser.role;$('#accountAvatar').textContent=currentUser.username.slice(0,2).toUpperCase();$('#accountSince').textContent='Fiók létrehozása: '+fmt(currentUser.created_at); }
$('#passwordForm').onsubmit=async e=>{
  e.preventDefault();const f=new FormData(e.target),b=e.target.querySelector('button');
  if(f.get('newPassword')!==f.get('repeat'))return toast('A két új jelszó nem egyezik.');
  b.disabled=true;try{await api('/api/password','POST',{currentPassword:f.get('currentPassword'),newPassword:f.get('newPassword')});e.target.reset();location.replace('/')}catch(err){toast(err.message);b.disabled=false}
};
async function loadRequests(){
  const d=await api('/api/requests'),body=$('#requestsTable');body.replaceChildren();
  const pending=d.requests.filter(u=>u.status==='pending').length;$('#pendingCount').textContent=pending+' függőben';updateBadge(pending);
  d.requests.forEach(u=>{
    const row=node('tr');cell(row,u.username);cell(row,fmt(u.created_at));statusCell(row,u.status);const actions=cell(row);
    if(u.status==='pending'){
      const box=node('div',undefined,'action-group'),select=roleSelect();
      box.append(select,button('Jóváhagyás','accept',async()=>{if(!confirm(u.username+' jóváhagyása '+select.value+' ranggal?'))return;await api('/api/requests/'+u.id,'PATCH',{action:'approve',role:select.value});toast('Kérelem jóváhagyva.');await loadRequests()}),
      button('Elutasítás','reject',async()=>{if(!confirm(u.username+' kérelmének elutasítása?'))return;await api('/api/requests/'+u.id,'PATCH',{action:'reject'});toast('Kérelem elutasítva.');await loadRequests()}));actions.append(box);
    }else actions.textContent='—';
    body.append(row);
  });if(!d.requests.length)empty(body,4,'Még nem érkezett regisztrációs kérelem.');
}
async function loadAudit(){
  const d=await api('/api/audit'),list=$('#auditList');list.replaceChildren();
  d.entries.forEach(e=>{const row=node('div',undefined,'audit-row');row.append(node('span',e.actor+' · '+e.action+(e.target?' · '+e.target:'')),node('small',fmt(e.created_at)));list.append(row)});
}
function renderUCPStatus(d){
  const label=d.online?'Online':!d.configured?'Nincs csatlakoztatva':d.lastSeen?'Nincs friss adat':'Kapcsolatra vár';
  const playerCount=d.online?d.players+' / '+d.capacity:'—';
  $('#ucpPlayers').textContent=playerCount;$('#ucpServerPlayers').textContent=playerCount;
  $('#ucpStatus').textContent=label;$('#ucpStatus').className='pill '+(d.online?'':'pending');
  $('#ucpServerLabel').textContent=label;$('#ucpSeen').textContent=d.lastSeen?fmt(d.lastSeen):'Még nincs adat';
  let host=$('#ucpChartHost');
  if(!host){host=node('div');host.id='ucpChartHost';$('#ucpRefresh').insertAdjacentElement('beforebegin',host)}
  updateStatusChart(host,d);
}
async function loadUCP(){
  const d=await api('/api/ucp'),u=d.user;
  $('#ucpName').textContent=u.username;$('#ucpUsername').textContent=u.username;
  $('#ucpRole').textContent=u.role;$('#ucpProfileRole').textContent=u.role;
  $('#ucpAvatar').textContent=u.username.slice(0,2).toUpperCase();
  $('#ucpDate').textContent=new Date().toLocaleDateString('hu-HU',{year:'numeric',month:'long',day:'numeric',weekday:'long'});
  $('#ucpCreated').textContent=fmt(u.created_at);$('#statCreated').textContent=fmt(u.created_at);
  $('#ucpLastLogin').textContent=d.lastLogin?fmt(d.lastLogin):'—';
  $('#statLastLogin').textContent=d.lastLogin?fmt(d.lastLogin):'—';$('#statRole').textContent=u.role;
  renderUCPStatus(d.server);
}
async function navigate(page){
  if(isUCP&&!['ucpHome','characters','statistics','profile'].includes(page)||!isUCP&&(!canACP||['ucpHome','characters','statistics'].includes(page)))return;
  if(['requests','permissions'].includes(page)&&!isOwner()||page==='audit'&&!can('audit.view')||page==='users'&&!can('users.view'))return;
  activePage=page;document.querySelectorAll('.page').forEach(e=>e.classList.toggle('hidden',e.id!==page+'Page'));
  document.querySelectorAll('.nav').forEach(e=>e.classList.toggle('active',e.dataset.page===page));$('#pageTitle').textContent=titles[page];
  try{await ({ucpHome:loadUCP,characters:async()=>{},statistics:loadUCP,dashboard:loadDashboard,users:loadUsers,requests:loadRequests,audit:loadAudit,permissions:loadPermissions,profile:loadProfile})[page]()}catch(e){toast(e.message)}
}
document.querySelectorAll('button.nav[data-page]').forEach(b=>b.onclick=()=>navigate(b.dataset.page));
document.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>navigate(b.dataset.go));
$('#ucpRefresh').onclick=()=>loadUCP().catch(e=>toast(e.message));
$('#refreshUsers').onclick=()=>loadUsers().catch(e=>toast(e.message));
$('#userSearch').oninput=renderUsers;$('#userFilter').onchange=renderUsers;
$('#refreshAudit').onclick=()=>loadAudit().catch(e=>toast(e.message));$('#refreshPermissions').onclick=()=>loadPermissions().catch(e=>toast(e.message));
$('#profileAvatar').onclick=()=>navigate('profile');$('#openRequests').onclick=()=>navigate('requests');
$('#refreshRequests').onclick=()=>loadRequests().catch(e=>toast(e.message));
$('#logoutBtn').onclick=async()=>{try{await api('/api/logout','POST');location.replace('/')}catch(e){toast(e.message)}};
(async()=>{try{
  const d=await api('/api/me');currentUser=d.user;roles=d.roles;permissions=d.permissions||[];canACP=d.canACP===true;
  if(!isUCP&&!canACP){location.replace('/ucp');return}
  document.title='Project-Alpha | '+(isUCP?'UCP':'ACP');
  $('#brandMode').textContent=isUCP?'USER CONTROL PANEL':'ADMIN CONTROL PANEL';
  document.querySelectorAll('[data-ucp]').forEach(x=>x.classList.toggle('hidden',!isUCP));
  const switcher=$('#modeSwitch');switcher.classList.toggle('hidden',!canACP);switcher.href=isUCP?'/acp':'/ucp';switcher.querySelector('span').textContent=isUCP?'Adminisztrátori panel':'Felhasználói panel';
  $('#profileName').textContent=currentUser.username;$('#profileRole').textContent=currentUser.role;$('#myRank').textContent=currentUser.role;
  $('#profileAvatar').textContent=currentUser.username.slice(0,2).toUpperCase();$('#welcomeName').textContent=currentUser.username;
  $('#welcomeDate').textContent=new Date().toLocaleDateString('hu-HU',{year:'numeric',month:'long',day:'numeric',weekday:'long'});
  $('[data-page="dashboard"]').classList.toggle('hidden',isUCP);
  $('[data-page="users"]').classList.toggle('hidden',isUCP||!can('users.view'));$('[data-page="audit"]').classList.toggle('hidden',isUCP||!can('audit.view'));
  for(const page of ['requests','permissions'])$('[data-page="'+page+'"]').classList.toggle('hidden',isUCP||!isOwner());
  await navigate(isUCP?'ucpHome':'dashboard');
  setInterval(()=>{if(activePage==='dashboard'&&!isUCP)loadServerStatus().catch(()=>{});if(activePage==='ucpHome'&&isUCP)loadUCP().catch(()=>{})},30000);
  if(!isUCP&&isOwner())setInterval(async()=>{try{const d=await api('/api/overview');updateBadge(d.pending);if(activePage==='dashboard')$('#dashboardPending').textContent=d.pending}catch{}},30000);
}catch(e){toast(e.message)}})();
