'use strict';
'require view';
'require rpc';
'require poll';

const fetchStatus = rpc.declare({object: 'luci.lotsman', method: 'status', reject: true});
const setLimits = rpc.declare({object:'luci.lotsman',method:'set_limits',params:['options'],reject:true});
const setProfile = rpc.declare({object:'luci.lotsman',method:'set_profile',params:['profile'],reject:true});
const css = `
#lotsman{--ok:#098066;--warn:#a75509;--bad:#bf343d;--line:rgba(127,140,151,.27);font:inherit;line-height:1.45;max-width:1120px;margin:auto;padding:6px 0 20px;font-variant-numeric:tabular-nums}
#lotsman *{box-sizing:border-box}
#lotsman .lm-panel{border:1px solid var(--line);border-radius:14px;padding:18px;margin:0;min-width:0;background:rgba(128,142,155,.035)}
#lotsman .lm-top,#lotsman .lm-row{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
#lotsman .lm-top{margin:0 0 18px}
#lotsman .lm-top strong{font-size:26px;letter-spacing:-.7px}
#lotsman .lm-small{font-size:13px;opacity:.78;line-height:1.5}
#lotsman .lm-alert{border-left:4px solid currentColor;padding:12px 16px;border-radius:4px 12px 12px 4px;line-height:1.5}
#lotsman .lm-ok{color:var(--ok);background:rgba(28,173,140,.1)}
#lotsman .lm-warn{color:var(--warn);background:rgba(214,137,45,.11)}
#lotsman .lm-bad{color:var(--bad);background:rgba(222,69,87,.09)}
#lotsman .lm-metrics,#lotsman .lm-columns{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:14px 0}
#lotsman .lm-columns{grid-template-columns:repeat(2,minmax(0,1fr))}
#lotsman .lm-number{font-size:30px;font-weight:650;line-height:1.3;margin:5px 0}
#lotsman .lm-title{font-size:17px;font-weight:650;margin-bottom:4px}
#lotsman .lm-row{padding:11px 0;border-bottom:1px solid var(--line)}
#lotsman .lm-row:last-child{border-bottom:0;padding-bottom:0}
#lotsman .lm-tag{display:inline-block;font-size:12px;font-weight:600;padding:3px 9px;border-radius:20px;white-space:nowrap}
#lotsman .lm-btn{font:inherit;color:inherit;cursor:pointer;background:transparent;border:1px solid var(--line);border-radius:9px;padding:7px 13px}
#lotsman .lm-btn:disabled{opacity:.55}
#lotsman .lm-note{margin-top:12px}
#lotsman .lm-ctrl{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
#lotsman .lm-ctrl label{font-size:13px;font-weight:500;display:flex;align-items:center;gap:7px;flex-wrap:wrap}
#lotsman select{font-size:14px;min-width:0;max-width:100%;width:auto;border-radius:8px;line-height:1.4;padding:6px 26px 6px 9px;height:auto}
#lotsman .lm-chart{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:7px;height:112px;background:repeating-linear-gradient(0deg,var(--line) 0 1px,transparent 1px 28px);margin:18px 0 4px;align-items:end}
#lotsman .lm-bin{display:flex;flex-direction:column-reverse;height:100%;gap:0;justify-content:flex-start;overflow:hidden}
#lotsman .lm-bin i{display:block;width:100%;flex-shrink:0}
#lotsman .lm-key{display:inline-block;width:10px;height:10px;margin-right:5px;border-radius:3px}
#lotsman .lm-legend{display:flex;font-size:13px;gap:9px 18px;flex-wrap:wrap;margin:15px 0 0}
#lotsman .lm-setting{padding:10px 0;display:flex;gap:12px;flex-wrap:wrap;align-items:center}
#lotsman .lm-head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
#lotsman .lm-major{background:#087667;color:white;border:1px solid #087667}
#lotsman .lm-btn:hover{box-shadow:0 0 0 2px var(--line)}
#lotsman .lm-row span:first-child{min-width:0;overflow-wrap:anywhere}
#lotsman .lm-number{overflow-wrap:anywhere}
#lotsman details{margin:12px 0}
#lotsman summary{cursor:pointer;font-weight:600}
@media(max-width:820px){#lotsman .lm-columns{grid-template-columns:1fr}#lotsman .lm-metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:520px){#lotsman .lm-panel{padding:13px}#lotsman .lm-metrics,#lotsman .lm-columns{gap:9px}#lotsman .lm-number{font-size:25px}#lotsman .lm-chart{gap:4px}#lotsman .lm-row{gap:6px}#lotsman .lm-ctrl label{justify-content:space-between;width:100%}}
@media(prefers-color-scheme:dark){#lotsman{--ok:#45ba9b;--warn:#e5a245;--bad:#ff787c}}
`;
function el(tag, cls, children) {
 const node=document.createElement(tag);
 if(cls) node.className=cls;
 for(const x of (Array.isArray(children)?children:[children]))
  if(x!=null) node.appendChild(x.nodeType ? x : document.createTextNode(String(x)));
 return node;
}
function ago(d,t) {
 if(!t||t>d.now+5) return 'нет данных';
 const n=Math.max(0,d.now-t);
 if(n<60)return n+' с назад';
 if(n<3600)return Math.floor(n/60)+' мин назад';
 if(n<86400)return Math.floor(n/3600)+' ч назад';
 return Math.floor(n/86400)+' дн. назад';
}
function badge(t,label){return el('span','lm-tag lm-'+t,label);}
function metric(title,value,note){return el('div','lm-panel',[el('div','lm-small',title),el('div','lm-number',value),el('div','lm-small',note)]);}
function panel(title,sub){return el('div','lm-panel',[el('div','lm-title',title),el('div','lm-small',sub)]);}
function row(label,value){return el('div','lm-row',[el('span','',label),value]);}
const profiles=['Быстрый','Сбалансированный','Осторожный'];
const gaps=['2 / 4 / 8','4 / 8 / 12','8 / 12 / 16'];
function duration(sec){
 if(sec<60)return Math.round(sec)+' с';
 return Math.floor(sec/60)+' мин '+Math.floor(sec%60)+' с';
}
// Rows contain a five-minute slot followed by outcome and latency totals.
function summary(d,period){
 const end=Math.floor(d.now/300),width=period/12;
 const bins=Array.from({length:12},()=>[0,0,0]);
 const sum=Array(14).fill(0);
 for(const r of d.history){
  if(!Array.isArray(r)||r.length!==14||!r.every(n=>Number.isSafeInteger(n)&&n>=0))continue;
  const age=end-r[0];
  if(age<0||age>=period)continue;
  const b=bins[11-Math.floor(age/width)];
  b[0]+=r[1];b[1]+=r[2];b[2]+=r[3]+r[4];
  for(let i=1;i<14;i++)sum[i]=i===9?Math.max(sum[i],r[i]):sum[i]+r[i];
 }
 return {sum,bins};
}
function timeline(d,bins,width){
 const labels=['Сбой подтверждён','Без смены пути','Нет результата DNS или резерва'];
 const colors=['#128873','#6888b6','#dc9140'];
 const chart=el('div','lm-chart');
 const peak=Math.max(1,...bins.map(b=>b[0]+b[1]+b[2]));
 const totals=[0,0,0];
 const start=Math.floor(d.now/300)+1-width*12;
 const clock=time=>new Date(time*1000).toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'});
 bins.forEach((b,index)=>{
  const bin=el('div','lm-bin');
  const begin=300*(start+index*width);
  bin.title=clock(begin)+' – '+clock(Math.min(begin+width*300,d.now))+' · '+b.map((v,i)=>labels[i]+' '+v).join(' · ');
  bin.setAttribute('aria-label',bin.title);
  b.forEach((v,i)=>{
   totals[i]+=v;
   const box=el('i','');box.style.height=(100*v/peak)+'%';box.style.background=colors[i];bin.appendChild(box);
  });
  chart.appendChild(bin);
 });
 const group=panel('Результаты проверок','Один столбец — '+(width===1?'5 минут':width===6?'30 минут':'2 часа')+'. Повторные попытки учитываются отдельно.');
 if(totals.some(Boolean)){
  group.appendChild(chart);
  group.appendChild(el('div','lm-head lm-small',[clock(start*300),'Пик за интервал · '+peak,clock(d.now)]));
 }else group.appendChild(el('div','lm-alert lm-note','За выбранный период проверок пока нет.'));
 const legend=el('div','lm-legend');
 labels.forEach((label,i)=>{
  const dot=el('i','lm-key');dot.style.background=colors[i];
  legend.appendChild(el('span','',[dot,label+' · ',el('b','',totals[i])]));
 });
 group.appendChild(legend);
 return group;
}
function statusView(d,opts){
 const out=el('div','');
 const {sum:s,bins}=summary(d,opts.period);
 const [fresh,one,two,ready]=d.queue;
 const queued=fresh+one+two+ready;
 const errors=[],warnings=[];
 if(!d.dns)errors.push('DNS Лоцмана не запущен.');
 if(!d.observer||d.now-d.observer>20||!d.engine||d.now-d.engine>60)errors.push('Наблюдатель не обновляется.');
 if(!d.synced&&d.mode!==2)warnings.push('Списки правил различаются.');
 if(!d.mode)warnings.push('Автопроверка приостановлена.');
 if(d.mode===2)warnings.push('Применяются изменения.');
 if(queued && d.control_wait>0)warnings.push('Проверка интернета или защитная пауза. До повторной попытки не более '+d.control_wait+' с по таймеру.');
 if(ready && d.apply_wait>0)warnings.push('Пауза перед применением правил. Осталось '+d.apply_wait+' с.');
 if(d.oldest>=opts.warn)warnings.push('Самая долгая проверка уже идёт '+duration(d.oldest)+'.');
 if(d.rules>=65)warnings.push('Достигнут лимит правил.');
 const normal=queued?'Лоцман работает. Идёт проверка новых маршрутов.':'Лоцман работает. Очередь пуста.';
 out.appendChild(el('div','lm-alert lm-'+(errors.length?'bad':warnings.length?'warn':'ok'),errors.concat(warnings).join(' ')||normal));
 out.appendChild(el('div','lm-metrics',[
  metric('Правила DNS',d.rules>=0?d.rules:'—','Лимит 65 имён'),
  metric('В очереди',queued,'Ожидают применения · '+ready),
  metric('Добавлено',s[5],'Новых правил за период'),
  metric('Среднее время',s[7]?duration(s[8]/s[7]):'—','От очереди до применения')
 ]));
 out.appendChild(timeline(d,bins,opts.period/12));
 const queue=panel('Очередь сейчас','Постоянное правило требует трёх подтверждений.');
 for(const item of [['Ожидают подтверждения',fresh],['Одно подтверждение',one],['Два подтверждения',two],['Готовы к применению',ready],['Ресурсы страниц в очереди',d.assets],['Самое долгое ожидание',queued?duration(d.oldest):'—']])
  queue.appendChild(row(item[0],el('b','',item[1])));
 const evidence=panel('Причины сбоев','Подтверждённые раунды за период');
 for(const item of [['Сброс соединения',s[11]],['Обрыв передачи',s[12]],['Тайм-аут или недоступный адрес',s[13]],['Другой отказ',Math.max(0,s[1]-s[11]-s[12]-s[13])],['Не прошла проверка интернета',s[6]]])
  evidence.appendChild(row(item[0],el('b','',item[1])));
 out.appendChild(el('div','lm-columns',[queue,evidence]));
 const performance=panel('Скорость применения','Изменение правила на роутере. Время открытия вкладки браузера не измеряется.');
 performance.appendChild(row('Уложились в 15 секунд',s[7]?s[10]+' из '+s[7]+' · '+Math.round(100*s[10]/s[7])+'%':'—'));
 performance.appendChild(row('Самое долгое применение',s[7]?duration(s[9]):'—'));
 performance.appendChild(row('Последнее изменение правил',ago(d,d.changed)));
 performance.appendChild(row('Наблюдатель',ago(d,d.observer)));
 performance.appendChild(row('Профиль',profiles[d.profile]));
 out.appendChild(performance);
 const names=['Доступ в интернет','До первой проверки','Прямое соединение','Ответ DNS','Подготовка резерва','Ответ через резерв','Применение правил','Поиск ресурсов страницы'];
 const samples=names.map(()=>[]);
 for(const [stamp,kind,ms] of d.stages||[]){
  if(stamp>Math.floor(d.now/300)-opts.period && samples[kind-1])samples[kind-1].push(ms);
 }
 const stages=panel('Где уходит время','Медиана и 95-й процентиль по последним 512 замерам за выбранный период. Этапы могут идти одновременно.');
 const fmt=v=>v<1000?v+' мс':(v/1000).toLocaleString('ru-RU',{maximumFractionDigits:2})+' с';
 samples.forEach((v,i)=>{
  v.sort((a,b)=>a-b);
  if(!v.length)return;
  const mid=Math.floor(v.length/2);
  const median=v.length%2?v[mid]:(v[mid-1]+v[mid])/2;
  stages.appendChild(row(names[i]+' · '+v.length,fmt(median)+(v.length>=20?' / '+fmt(v[Math.ceil(v.length*.95)-1]):'')));
 });
 stages.appendChild(el('div','lm-small lm-note',samples.some(v=>v.length)?'После 20 замеров справа появится время, в которое укладываются 95% проверок.':'За этот период замеров ещё нет.'));
 const controls=samples[0];
 if(controls.length>=5 && controls[Math.floor(controls.length/2)]>=2500)
  stages.appendChild(el('div','lm-alert lm-warn','Контрольные запросы занимают 2,5 с и дольше как минимум в половине замеров. Проверьте качество соединения перед изменением тайм-аутов.'));
 out.appendChild(stages);
 const diagnostics=panel('Качество соединения','Проверка второго выхода выполняется только при сбое основного. Успех означает получение проверяемой страницы.');
 if(Array.isArray(d.effective)&&d.effective.length===3){
  diagnostics.appendChild(row('Последняя проверка',ago(d,d.effective[0])));
  diagnostics.appendChild(row('Соединение / ожидание данных',d.effective[1]+' с / '+d.effective[2]+' с'));
 }else diagnostics.appendChild(el('div','lm-small','Фактические интервалы появятся после проверки связи.'));
 let other=0,failed=0;
 for(const [stamp,kind] of d.stages||[]){
  if(stamp<=Math.floor(d.now/300)-opts.period)continue;
  if(kind===9)other++;
  if(kind===10)failed++;
 }
 diagnostics.appendChild(row('Помог другой выход',other));
 diagnostics.appendChild(row('Успех не подтверждён',failed));
 out.appendChild(diagnostics);
 out.appendChild(el('div','lm-small lm-note','Счётчики в памяти · начало сбора '+ago(d,d.since)+' · хранение до суток. Имена сайтов и адреса устройств в статистику не попадают.'));
 return out;
}
function choice(title,values,selected){
 const control=el('select','');
 for(const [id,title] of values){
  const option=el('option','',title);
  option.value=String(id);control.appendChild(option);
 }
 control.value=String(selected);
 return {control,label:el('label','',[title,control])};
}
return view.extend({
 render:function(){
  const root=el('div','');root.id='lotsman';
  const stamp=el('div','lm-small','Получение данных…'),body=el('div','');
  const btn=el('button','lm-btn','Обновить');btn.type='button';
  const defaults={period:288,warn:60,interval:15};
  const ranges={period:[[12,'1 час'],[72,'6 часов'],[288,'24 часа']],warn:[[15,'15 с'],[30,'30 с'],[60,'1 мин'],[120,'2 мин']],interval:[[0,'Вручную'],[5,'5 с'],[15,'15 с'],[30,'30 с'],[60,'1 мин']]};
  const opts=Object.assign({},defaults);
  try{
   const saved=JSON.parse(localStorage.getItem('lotsman.dashboard.v2')||'{}');
   for(const k of Object.keys(ranges))if(ranges[k].some(v=>v[0]===saved[k]))opts[k]=saved[k];
  }catch(_){}
  let last=null,inFlight=null,dirty=false,saving=false;
  root.appendChild(el('style','',css));
  root.appendChild(el('div','lm-top',[el('div','',[el('strong','','Лоцман'),stamp]),btn]));
  const period=choice('Статистика за',ranges.period,opts.period);
  const interval=choice('Обновление',ranges.interval,opts.interval);
  const warn=choice('Предупреждать при ожидании',ranges.warn,opts.warn);
  const settings=el('details','lm-panel',[el('summary','','Настройки проверок и панели')]);
  const profile=choice('Профиль на роутере',profiles.map((x,i)=>[i,x]),0);
  const apply=el('button','lm-btn lm-major','Применить профиль');apply.type='button';apply.disabled=true;
  const note=el('div','lm-small',''),feedback=el('div','lm-small');
  feedback.setAttribute('role','status');
  const writable=typeof L!=='undefined'&&typeof L.hasViewPermission==='function'&&L.hasViewPermission();
  function profileState(){
   const i=Number(profile.control.value);
   profile.control.disabled=!last||!writable||saving;
   apply.disabled=profile.control.disabled||last.profile===i;
   note.textContent='Минимальные паузы между проверками — '+gaps[i]+' с для сброса, обрыва передачи и тайм-аута соответственно. Для неоднозначных отказов пауза дольше. Профиль действует со следующего цикла.';
  }
  profile.control.addEventListener('change',()=>{dirty=!!last&&last.profile!==Number(profile.control.value);feedback.textContent='';profileState();});
  apply.addEventListener('click',async function(){
   if(apply.disabled)return;
   saving=true;profileState();feedback.textContent='Сохранение…';
   const index=Number(profile.control.value);
   try{
    const reply=await setProfile(['fast','balanced','careful'][index]);
    if(!reply||reply.saved!==true)throw new Error('write');
    if(inFlight)await inFlight;
    dirty=false;await refresh();
    feedback.textContent=last&&last.profile===index?'Профиль сохранён.':'Не удалось проверить сохранение. Обновите страницу.';
   }catch(_){feedback.textContent='Не удалось сохранить профиль. Проверьте права доступа.';}
   finally{saving=false;profileState();}
  });
  settings.appendChild(el('div','lm-setting lm-ctrl',[profile.label,apply]));
  settings.appendChild(note);settings.appendChild(feedback);
  if(!writable)settings.appendChild(el('div','lm-small','Изменение профиля доступно администратору.'));
  const fields=[
   choice('Установка соединения', [5,6,7].map(n=>[n,n+' с']),5),
   choice('Ожидание данных',[8,9,10,12].map(n=>[n,n+' с']),8),
   choice('Адаптация к задержкам',[[1,'Включена'],[0,'Выключена']],1),
   choice('Новые сайты',[[2,'До двух параллельно'],[1,'По очереди']],2),
   choice('При отказе выхода',[[1,'Проверить другой'],[0,'Без сравнения']],1)
  ];
  const options=()=>fields.map(f=>f.control.value).join(':');
  const saveLimits=el('button','lm-btn','Сохранить параметры');
  const defaultsBtn=el('button','lm-btn','Вернуть стандартные');
  saveLimits.type=defaultsBtn.type='button';
  const notice=el('div','lm-small');notice.setAttribute('role','status');
  let edited=false,writing=false;
  function showLimits(code){
   const parts=code.split(':');
   fields.forEach((f,i)=>{f.control.value=parts[i];});
  }
  function limitsState(){
   const disabled=!writable||!last||!last.options||writing;
   fields.forEach(f=>{f.control.disabled=disabled;});
   defaultsBtn.disabled=disabled;
   saveLimits.disabled=disabled||options()===last.options;
  }
  function changed(){
   edited=!!last&&options()!==last.options;notice.textContent='';limitsState();
  }
  fields.forEach(f=>f.control.addEventListener('change',changed));
  defaultsBtn.addEventListener('click',()=>{showLimits('5:8:1:2:1');changed();});
  saveLimits.addEventListener('click',async ()=>{
   if(saveLimits.disabled)return;
   const code=options();
   writing=true;limitsState();notice.textContent='Сохранение…';
   try{
    const reply=await setLimits(code);
    if(!reply||reply.saved!==true)throw new Error('write');
    if(inFlight)await inFlight;
    edited=false;await refresh();
    notice.textContent=last&&last.options===code?'Параметры сохранены.':'Проверьте сохранение после обновления.';
   }catch(_){notice.textContent='Ошибка сохранения. Проверьте права в LuCI.';}
   finally{writing=false;limitsState();}
  });
  settings.appendChild(el('div','lm-title lm-note','Параметры проверки на роутере'));
  settings.appendChild(el('div','lm-setting lm-ctrl',fields.map(f=>f.label)));
  settings.appendChild(el('div','lm-small','При задержке контрольных запросов от 1,5 с оба интервала увеличиваются на 1 с, от 3 с — на 2 с. Лимит загрузки одного ответа — 29 с.'));
  settings.appendChild(el('div','lm-small','Другой выход проверяет главную страницу не чаще раза в минуту. Его ответ служит для диагностики и не меняет маршрут.'));
  settings.appendChild(el('div','lm-setting lm-ctrl',[saveLimits,defaultsBtn]));
  settings.appendChild(notice);
  settings.appendChild(el('div','lm-title lm-note','В этом браузере'));
  settings.appendChild(el('div','lm-setting lm-ctrl',[interval.label,warn.label]));
  settings.appendChild(el('div','lm-small','Порог меняет только предупреждение на панели.'));
  root.appendChild(el('div','lm-ctrl',period.label));root.appendChild(settings);
  root.appendChild(body);
  function refresh(){
   if(inFlight)return inFlight;
   btn.disabled=true;
   inFlight=Promise.resolve().then(function(){return fetchStatus();}).then(function(d){
    if(!d||!d.now||!Array.isArray(d.history)||!Array.isArray(d.queue)||d.queue.length!==4||!profiles[d.profile])throw new Error('status');
    body.replaceChildren(statusView(d,opts));last=d;
    if(!edited&&d.options)showLimits(d.options);
    if(!dirty)profile.control.value=String(d.profile);
    stamp.textContent='Обновлено в '+new Date(d.now*1000).toLocaleTimeString('ru-RU');
   }).catch(function(){
    last=null;body.replaceChildren(el('div','lm-alert lm-bad','Нет данных от Лоцмана. Проверьте доступ к LuCI и повторите запрос.'));
    stamp.textContent='Данные недоступны';
   }).finally(function(){inFlight=null;btn.disabled=false;profileState();limitsState();});
   return inFlight;
  }
  for(const [k,item] of Object.entries({period,interval,warn}))item.control.addEventListener('change',()=>{
   opts[k]=Number(item.control.value);
   try{localStorage.setItem('lotsman.dashboard.v2',JSON.stringify(opts));}catch(_){}
   if(k==='interval'){poll.remove(refresh);if(opts.interval)poll.add(refresh,opts.interval);}
   if(last)body.replaceChildren(statusView(last,opts));
  });
  btn.addEventListener('click',refresh);
  if(opts.interval)poll.add(refresh,opts.interval);
  return refresh().then(function(){return root;});
 },
 handleSaveApply:null,handleSave:null,handleReset:null
});
