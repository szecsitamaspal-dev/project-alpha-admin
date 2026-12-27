const form=document.querySelector('#loginForm'),error=document.querySelector('#loginError');
fetch('/api/me',{cache:'no-store'}).then(r=>{if(r.ok)location.replace('/panel')}).catch(()=>{});
form.addEventListener('submit',async e=>{
  e.preventDefault();error.textContent='';const submit=form.querySelector('button');submit.disabled=true;
  const f=new FormData(form);
  try{
    const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json','X-PA-Request':'1'},body:JSON.stringify({username:f.get('username'),password:f.get('password')})});
    const d=await r.json();if(!r.ok)throw Error(d.error);location.replace('/panel');
  }catch(err){error.textContent=err.message||'Nem sikerült kapcsolódni.'}finally{submit.disabled=false}
});
