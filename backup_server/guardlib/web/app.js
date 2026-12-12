'use strict';
let state=null;
const $=id=>document.getElementById(id);
function node(tag,text){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;return n;}
async function refresh(){
  try{const r=await fetch('api/state',{cache:'no-store'});if(!r.ok)throw Error();state=await r.json();render();}
  catch{$('status').textContent='Нет доступа. Откройте приложение через Home Assistant под администратором.';}
}
async function action(body,button){
  if(button)button.disabled=true;
  try{const r=await fetch('api/action',{method:'POST',headers:{'Content-Type':'application/json','X-Backup-Guard-CSRF':state.csrf},body:JSON.stringify(body)});
    const result=await r.json();if(!r.ok)throw Error(result.error||'action_rejected');
    $('result').replaceChildren(node('p',result.message||'Запрос принят.'));
    if(result.code){
      const t=node('textarea'),copy=node('button','Скопировать код'),hide=node('button','Скрыть код');
      t.readOnly=true;t.value=result.code;t.setAttribute('aria-label','Код сопряжения, подтверждения или изменения лимита');
      copy.onclick=async()=>{
        t.focus();t.select();
        try{await navigator.clipboard.writeText(t.value);copy.textContent='Скопировано';}
        catch{copy.textContent='Код выделен. Нажмите Ctrl+C или выберите «Копировать»';}
      };
      hide.onclick=()=>$('result').replaceChildren();
      $('result').append(node('p','Передайте код целиком только администратору второй стороны.'),t,copy,hide);
    }
    $('result').scrollIntoView({block:'nearest'});
    if(result.url&&/^download\/[a-f0-9]{48}$/.test(result.url)){const a=node('a','Скачать проверенный архив');a.href=result.url;a.download='';$('result').append(a);}
    await refresh();
  }catch{try{const r=await fetch('api/state',{cache:'no-store'});if(r.ok){state=await r.json();$('status').textContent=state.message;}}catch{}$('result').replaceChildren(node('p','Действие отклонено. Проверьте настройки и состояние приложения. Повторное создание копии автоматически не выполняется.'));}
  finally{if(button)button.disabled=false;}
}
function button(parent,text,body,danger=false){const b=node('button',text);b.type='button';if(danger)b.className='danger';b.onclick=()=>{const data=typeof body==='function'?body():body;if(data&&(!danger||confirm(text+'?')))action(data,b);};parent.append(b);}
function input(parent,label,key,value='',type='text'){const l=node('label',label),i=node(type==='textarea'?'textarea':'input');if(type!=='textarea')i.type=type;i.value=value;i.id=key;l.append(i);parent.append(l);return i;}
function fieldset(parent,title){const s=node('div');s.append(node('h2',title));parent.append(s);return s;}
function render(){
  $('role').textContent=state.role==='server'?'Server':'Client';
  $('status').textContent=state.message||state.state||'Ожидание настройки';
  for(const id of ['setup','clients','actions'])$(id).replaceChildren();
  // The backend supplies only an explicit public view, never private state.
  for(const form of state.forms||(state.form?[state.form]:[])){const area=fieldset($('setup'),form.title);const values={};
    for(const f of form.fields){const l=node('label',f.label);let i;
      if(f.choices){i=node('select');i.append(node('option',''));for(const c of f.choices){const o=node('option',c.label);o.value=c.value;i.append(o);}i.value=f.value||'';}
      else{i=node(f.type==='textarea'?'textarea':'input');if(f.type!=='textarea')i.type=f.type||'text';i.value=f.value??'';if(f.type==='checkbox')i.checked=Boolean(f.value);}
      if(f.min!==undefined)i.min=f.min;if(f.max!==undefined)i.max=f.max;
      if(f.type!=='checkbox')i.required=true;
      if(f.type==='number'&&f.min===undefined)i.min=f.key==='keepalive'?0:1;
      if(f.key==='port')i.max=65535;
      l.append(i);
      if(f.key==='timezone'){
        const zone=Intl.DateTimeFormat().resolvedOptions().timeZone;
        if(zone){const use=node('button','Из браузера · '+zone);use.type='button';use.onclick=()=>{i.value=zone;};l.append(use);}
      }
      if(f.help)l.append(node('small',f.help));area.append(l);values[f.key]={input:i,type:f.type};
    }
    if(values.mode){
      const hint=node('p'),port=values.port.input;
      area.append(hint);
      function updateMode(changed){
        const wg=values.mode.input.value==='wireguard';
        for(const key of ['subnet','keepalive','mtu']){
          const i=values[key].input;
          i.parentElement.hidden=!wg;i.disabled=!wg;
        }
        if(changed&&port.value===(wg?'22000':'51820'))port.value=wg?'51820':'22000';
        hint.textContent='В HA откройте «Конфигурация → Сеть → Показать отключенные порты». Включите только '+
          (wg?'51820/UDP для встроенного WireGuard.':'22000/TCP для TLS. Этот режим подходит и для готового VPN между роутерами.')+
          ' Укажите здесь порт, доступный клиенту. Внутри VPN открывать порт в интернет не нужно.';
      }
      values.mode.input.onchange=()=>updateMode(true);updateMode(false);
    }
    button(area,form.submit,()=>{
      for(const field of Object.values(values)){
        if(!field.input.checkValidity()){field.input.reportValidity();return null;}
      }
      const body={action:form.action};for(const [k,f] of Object.entries(values))body[k]=f.type==='checkbox'?f.input.checked:f.type==='number'?Number(f.input.value):f.input.value;return body;});
  }
  for(const c of state.clients||[]){const d=fieldset($('clients'),c.label);const message=node('p',c.message);message.id='client-'+c.id;d.append(message);if(c.running&&!c.revoked){for(const [action,label] of [['pause','Пауза'],['resume','Продолжить'],['recheck','Проверить архивы']])button(d,label,{action,pair_id:c.id});}if(!c.revoked)button(d,'Отключить клиента',{action:'revoke',pair_id:c.id},true);}
  for(const a of state.actions||[])button($('actions'),a.label,{action:a.action},Boolean(a.danger));
}
refresh();
// Update progress and CSRF without replacing a form or a code being copied.
setInterval(async()=>{try{const r=await fetch('api/state',{cache:'no-store'});if(r.ok&&state){const next=await r.json();if(JSON.stringify(next.forms.map(f=>f.action))!==JSON.stringify(state.forms.map(f=>f.action))||
        JSON.stringify(next.actions)!==JSON.stringify(state.actions)){
        if(!document.activeElement?.closest('#setup')||!next.forms.some(f=>state.forms.some(s=>s.action===f.action))){
          state=next;render();return;
        }
      }
      state.csrf=next.csrf;$('status').textContent=next.message;for(const c of next.clients||[]){const p=$('client-'+c.id);if(p)p.textContent=c.message;}}}catch{}},5000);
