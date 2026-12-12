'use strict';
let state=null;
const $=id=>document.getElementById(id);
function node(tag,text){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;return n;}
function download(name,data){
  const a=node('a'),url=URL.createObjectURL(new Blob([data],{type:'text/plain;charset=utf-8'}));
  a.href=url;a.download=name;document.body.append(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(url),30000);
}
function displayChecks(checks){
  const report=['Backup Guard · '+state.role+' · '+new Date().toISOString()];
  for(const check of checks){
    const text=(check.ok?'✓ ':'• ')+check.label+(check.ok?'':' — '+check.fix);
    report.push(text);
    const line=node('p',text);line.className=check.ok?'good':'attention';$('result').append(line);
  }
  const save=node('button','Скачать отчёт');
  save.onclick=()=>download('backup-guard-report.txt',report.join('\n'));
  $('result').append(save);
}
function drawGuide(){
  const g=state.guide,el=$('guide');el.replaceChildren();if(!g)return;
  const list=node('ol');
  for(const [idx,title] of g.steps.entries()){
    const item=node('li',(idx<g.stage?'✓ ':String(idx+1)+' · ')+title);
    if(idx===g.stage)item.setAttribute('aria-current','step');
    list.append(item);
  }
  el.append(list,node('p',g.hint));
}
function attachImport(l,i){
  const choose=node('input');choose.type='file';choose.accept='.txt';choose.setAttribute('aria-label','Загрузить код из файла');
  choose.onchange=async()=>{
    const file=choose.files[0];if(!file)return;i.value='';
    try{
      if(file.size>32768)throw Error();
      const raw=(await file.text()).trim();JSON.parse(raw);i.value=raw;
    }catch{choose.value='';$('status').textContent='Выберите текстовый файл кода Backup Guard до 32 КБ.';}
  };
  l.append(choose);
}
async function refresh(){
  try{const r=await fetch('api/state',{cache:'no-store'});if(!r.ok)throw Error();state=await r.json();render();}
  catch{$('status').textContent='Нет доступа. Откройте приложение через Home Assistant под администратором.';}
}
async function action(body,button){
  if(button)button.disabled=true;
  try{const r=await fetch('api/action',{method:'POST',headers:{'Content-Type':'application/json','X-Backup-Guard-CSRF':state.csrf},body:JSON.stringify(body)});
    const result=await r.json();if(!r.ok)throw Error(result.error||'action_rejected');
    $('result').replaceChildren(node('p',result.message||'Запрос принят.'));
    if(result.checks){
      displayChecks(result.checks);
      if(state.role==='client'){
        const open=node('a','Настройки резервных копий HA');
        open.href='/config/backup';open.target='_blank';open.rel='noopener noreferrer';$('result').append(open);
      }
    }
    if(result.code){
      const t=node('textarea'),copy=node('button','Скопировать код'),hide=node('button','Скрыть код');
      t.readOnly=true;t.value=result.code;t.setAttribute('aria-label','Код сопряжения, подтверждения или изменения лимита');
      copy.onclick=async()=>{
        t.focus();t.select();
        try{await navigator.clipboard.writeText(t.value);copy.textContent='Скопировано';}
        catch{copy.textContent='Код выделен. Нажмите Ctrl+C или выберите «Копировать»';}
      };
      hide.onclick=()=>$('result').replaceChildren();
      const save=node('button','Сохранить код в файл');
      save.onclick=()=>download('backup-guard-code.txt',t.value);
      $('result').append(node('p','Передайте код только администратору второй стороны по защищённому каналу. После обмена удалите файл кода.'),t,copy,save,hide);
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
  drawGuide();
  for(const id of ['setup','clients','actions','utilities'])$(id).replaceChildren();
  // The backend supplies only an explicit public view, never private state.
  for(const form of state.forms||(state.form?[state.form]:[])){let parent=$('setup');
    const main=['quick_start','configure_server','reconfigure_server','pair','invite'].includes(form.action);
    if(!main){
      parent=node('details');parent.append(node('summary',form.title));
      parent.open=['confirm'].includes(form.action)||
        (form.action==='configure_client'&&!state.forms.some(f=>['quick_start','pair'].includes(f.action))&&state.guide?.stage!==1);
      $('setup').append(parent);
    }
    const area=main?fieldset(parent,form.title):node('div');
    if(!main)parent.append(area);
    const values={};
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
        if(zone&&['quick_start','configure_server'].includes(form.action)&&i.value==='UTC')i.value=zone;
        if(zone){const use=node('button','Из браузера · '+zone);use.type='button';use.onclick=()=>{i.value=zone;};l.append(use);}
      }
      if(f.help)l.append(node('small',f.help));area.append(l);
      if(f.key==='code'){i.spellcheck=false;i.autocomplete='off';attachImport(area,i);}
      values[f.key]={input:i,type:f.type};
    }
    if(form.action==='quick_start'){
      area.prepend(node('p','В HA откройте «Настройки → Система → Резервные копии». Проверьте шифрование, состав и расписание кнопкой выше.'));
    }
    if(values.mode){
      const params=node('details');params.append(node('summary','Дополнительные параметры WireGuard'));
      for(const key of ['subnet','keepalive','mtu'])params.append(values[key].input.parentElement);
      area.append(params);
      const hint=node('p'),port=values.port.input;
      area.append(hint);
      function updateMode(changed){
        const wg=values.mode.input.value==='wireguard';params.hidden=!wg;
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
      const body={action:form.action};for(const [k,f] of Object.entries(values))body[k]=f.type==='checkbox'?f.input.checked:(f.type==='number'||f.type==='profile')?Number(f.input.value):f.input.value;return body;});
  }
  for(const c of state.clients||[]){const d=fieldset($('clients'),c.label);const message=node('p',c.message);message.id='client-'+c.id;d.append(message);if(c.running&&!c.revoked){for(const [action,label] of [['pause','Пауза'],['resume','Продолжить'],['recheck','Проверить архивы']])button(d,label,{action,pair_id:c.id});}if(!c.revoked)button(d,'Отключить клиента',{action:'revoke',pair_id:c.id},true);}
  for(const a of state.actions||[])button($(['diagnose','refresh'].includes(a.action)?'utilities':'actions'),a.label,{action:a.action},Boolean(a.danger));
}
refresh();
// Update progress and CSRF without replacing a form or a code being copied.
setInterval(async()=>{try{const r=await fetch('api/state',{cache:'no-store'});if(r.ok&&state){const next=await r.json();if(JSON.stringify(next.forms.map(f=>f.action))!==JSON.stringify(state.forms.map(f=>f.action))||
        JSON.stringify(next.actions)!==JSON.stringify(state.actions)){
        if(!document.activeElement?.closest('#setup')||!next.forms.some(f=>state.forms.some(s=>s.action===f.action))){
          state=next;render();return;
        }
      }
      if(JSON.stringify(next.guide)!==JSON.stringify(state.guide)){state.guide=next.guide;drawGuide();}
      state.csrf=next.csrf;$('status').textContent=next.message;for(const c of next.clients||[]){const p=$('client-'+c.id);if(p)p.textContent=c.message;}}}catch{}},5000);
