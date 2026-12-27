const $=s=>document.querySelector(s);
let currentUser,roles=[],canAudit=false,activePage='dashboard',toastTimer;
const titles={dashboard:'Áttekintés',users:'Felhasználók',requests:'Regisztrációs kérelmek',audit:'Admin napló'};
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
function roleSelect(value='Admin 1'){const s=node('select');s.setAttribute('aria-label','Rang');roles.filter(r=>r!=='Tulajdonos').forEach(r=>{const o=node('option',r);o.value=r;o.selected=r===value;s.append(o)});return s}
function cell(row,text){const td=node('td',text);row.append(td);return td}
function statusCell(row,s){cell(row).append(node('span',statuses[s]||s,'pill '+(s==='active'?'':s==='pending'?'pending':'off')))}
function empty(body,cols,msg){const row=node('tr'),td=cell(row,msg);td.colSpan=cols;body.append(row)}
async function loadDashboard(){const d=await api('/api/users');$('#userCount').textContent=d.users.length}
async function loadUsers(){
  const d=await api('/api/users'),body=$('#usersTable');body.replaceChildren();
  d.users.forEach(u=>{
    const row=node('tr');cell(row,u.username);cell(row,u.role);statusCell(row,u.status);
    const actions=cell(row);
    if(currentUser.role==='Tulajdonos'&&u.role!=='Tulajdonos'){
      const box=node('div',undefined,'action-group'),select=roleSelect(u.role);
      box.append(select,button('Mentés','',async()=>{await api('/api/users/'+u.id,'PATCH',{action:'role',role:select.value});toast('Rang mentve.');await loadUsers()}),
      button(u.status==='active'?'Letiltás':'Aktiválás',u.status==='active'?'reject':'accept',async()=>{if(!confirm(u.username+' – biztosan módosítod a hozzáférést?'))return;await api('/api/users/'+u.id,'PATCH',{action:u.status==='active'?'disable':'enable'});await loadUsers();toast('Hozzáférés frissítve.')}));
      actions.append(box);
    }else actions.textContent='—';
    body.append(row);
  });
  if(!d.users.length)empty(body,4,'Nincs felhasználó.');
}
async function loadRequests(){
  const d=await api('/api/requests'),body=$('#requestsTable');body.replaceChildren();
  $('#pendingCount').textContent=d.requests.filter(u=>u.status==='pending').length+' függőben';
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
async function navigate(page){
  if(page==='requests'&&currentUser.role!=='Tulajdonos'||page==='audit'&&!canAudit)return;
  activePage=page;document.querySelectorAll('.page').forEach(e=>e.classList.toggle('hidden',e.id!==page+'Page'));
  document.querySelectorAll('.nav').forEach(e=>e.classList.toggle('active',e.dataset.page===page));$('#pageTitle').textContent=titles[page];
  try{await ({dashboard:loadDashboard,users:loadUsers,requests:loadRequests,audit:loadAudit})[page]()}catch(e){toast(e.message)}
}
document.querySelectorAll('.nav').forEach(b=>b.onclick=()=>navigate(b.dataset.page));
$('#refreshUsers').onclick=()=>loadUsers().catch(e=>toast(e.message));
$('#refreshRequests').onclick=()=>loadRequests().catch(e=>toast(e.message));
$('#logoutBtn').onclick=async()=>{try{await api('/api/logout','POST');location.replace('/')}catch(e){toast(e.message)}};
(async()=>{try{const d=await api('/api/me');currentUser=d.user;roles=d.roles;canAudit=d.canAudit;$('#profileName').textContent=currentUser.username;$('#profileRole').textContent=currentUser.role;$('#myRank').textContent=currentUser.role;$('.avatar').textContent=currentUser.username.slice(0,2).toUpperCase();$('[data-page="requests"]').classList.toggle('hidden',currentUser.role!=='Tulajdonos');$('[data-page="audit"]').classList.toggle('hidden',!canAudit);await navigate('dashboard')}catch(e){toast(e.message)}})();
