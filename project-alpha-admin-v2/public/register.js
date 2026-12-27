const form=document.querySelector('#registerForm'),message=document.querySelector('#message');
form.addEventListener('submit',async e=>{
  e.preventDefault();message.textContent='';message.classList.remove('success');const button=form.querySelector('button');button.disabled=true;
  const f=new FormData(form);
  try{
    const r=await fetch('/api/register',{method:'POST',headers:{'Content-Type':'application/json','X-PA-Request':'1'},body:JSON.stringify({username:f.get('username'),password:f.get('password')})});
    const d=await r.json();if(!r.ok)throw Error(d.error);
    message.classList.add('success');message.textContent='Sikeres regisztráció! A fiókod jóváhagyásra vár. Jóváhagyás után be tudsz lépni.';form.reset();form.classList.add('hidden');
  }catch(err){message.textContent=err.message||'Nem sikerült kapcsolódni.'}finally{button.disabled=false}
});
