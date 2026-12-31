'use strict';
'require view';
'require rpc';
'require poll';

const api = (method, params) => rpc.declare({object: 'luci.lotsmanctl', method, params, reject: true});
const listServices=api('services',[]);
const reserve=api('reserve',['host']);
const unreserve=api('unreserve',['host']);
const moduleCall=(object,method,params=[])=>rpc.declare({object,method,params,reject:true});
const observer=moduleCall('luci.lotsman','status');
const subscription=moduleCall('luci.lotsmanfeed','subscription');
const testFeed=moduleCall('luci.lotsmanfeed','test_feed');
const syncFeed=moduleCall('luci.lotsmanfeed','sync_feed');
const feedText={disabled:'Не настроена',idle:'Нет проверок',busy:'В работе',checking:'Проверяется',applying:'Обновляется',checked:'Проверка пройдена',updated:'Обновлена',failed:'Ошибка проверки или обновления'};
const status = api('status', []);
const preview = api('preview', ['mode', 'profile', 'exit']);
const applyPolicy = api('apply', ['mode', 'profile', 'exit']);
const diagnose = api('diagnose', ['host']);
const recheck = api('recheck', ['host']);

function row(label, control) {
 return E('div', {class:'cbi-value'}, [
  E('div', {class:'cbi-value-title'}, label),
  E('div', {class:'cbi-value-field'}, [control])
 ]);
}
function select(items) {
 return E('select', {class:'cbi-input-select'}, Object.keys(items).map(k=>E('option',{value:k},items[k])));
}
function button(label, fn) {
 return E('button',{class:'cbi-button cbi-button-action',type:'button',click:fn},label);
}
function display(node, text) { node.textContent = text; }
const modes = {auto:'Автоматически',direct:'Только напрямую'};
const profiles = {fast:'Быстрый',balanced:'Сбалансированный',careful:'Осторожный'};
const routes = {direct:'напрямую',backup:'резерв',failed:'ошибка подключения'};
const reasons = {tls_ok:"TLS доступен напрямую",tls_stall:'тайм-аут TLS',reset:'ранний сброс TCP',timeout:'тайм-аут TCP',unconfirmed:'сбой не подтверждён'};

return view.extend({
 handleSaveApply:null,handleSave:null,handleReset:null,
 render:function() {
  const values = {};
  const field = (name,label) => row(label,values[name]=E('span',{},'—'));
  const overview=E('div',{class:'cbi-section'},[
   E('h3',{},'Состояние'),field('observer','Обработка доменов'),field('active','Рабочие правила'),
   field('service','Контроллер'),field('policy','Профиль контроллера'),field('feed','Подписка')
  ]);
  const info=E('details',{class:'cbi-section'},[
   E('summary',{style:'cursor:pointer;font-weight:600'},'Статистика контроллера'),
   field('opens','Соединения'),field('failures','Ошибки соединения'),
   field('body','После TLS · паузы / сбросы'),field('cdn','DNS · повторы / восстановлено'),
   field('timing','Последние успешные проверки · DNS / TCP / TLS, мс'),
   field('udpLoss','UDP · без ответа / ошибок / отброшено'),field('disk','Память решений')
  ]);
  const exit=select({0:'Автоматический выбор'}), mode=select(modes), profile=select(profiles), notice=E('p',{}), result=E('p',{});
  const host=E('input',{class:'cbi-input-text',placeholder:'example.org',maxlength:90,autocomplete:'off'});
  let initialized=false;
  let busy=false;
  async function feed(fn){
   if(busy)return;
   busy=true;
   check.disabled=sync.disabled=true;
   try{
    const r=await fn();
    display(values.feed,feedText[r.state]||'Нет данных');
    check.disabled=!['idle','checked','updated','failed'].includes(r.state);
    sync.disabled=r.state!=='checked';
   }catch(e){display(values.feed,'Нет доступа к подписке');}
   finally{busy=false;}
  }
  async function live(){
   try{
    const d=await observer();
    const label=!d.dns?'Ошибка DNS':d.mode===0?'Автопроверка на паузе':d.mode===2?'Применение правил':!d.synced?'Проверить синхронизацию':!d.observer||d.now-d.observer>20?'Нет данных наблюдателя':'Работает';
    display(values.observer,label);
    display(values.active,d.rules>=0?String(d.rules)+' · готово к применению '+(d.queue||[])[3]:'—');
   }catch(e){display(values.observer,'Нет данных наблюдателя');display(values.active,'—');}
  }
  async function control(){
   try{
    const s=await status(),c=s.counts;
    if(!initialized){
     for(let i=1;i<=s.exit_count;i++)exit.appendChild(E('option',{value:String(i)},'Выход '+i));
     exit.value=String(s.settings.exit||0);mode.value=s.settings.mode;profile.value=s.settings.profile;initialized=true;
    }
    display(values.service,s.version+' / '+s.transport);
    display(values.policy,modes[s.settings.mode]+' · '+profiles[s.settings.profile]+(s.settings.exit?' · выход '+s.settings.exit:' · автовыбор'));
    display(values.opens,c.Direct+' напрямую, '+c.Backup+' через резерв');
    display(values.failures,c.Failed);
    display(values.body,[c.BodyIdle||0,c.BodyReset||0].join(' / '));
    display(values.cdn,[c.DNSRechecks||0,c.DNSRecovered||0].join(' / '));
    display(values.timing,[s.dns_us,s.tcp_us,s.tls_us].map(v=>v>0?(v/1000).toFixed(1):'—').join(' / '));
    display(values.udpLoss,[s.udp_unanswered||0,s.udp_errors||0,s.udp_drops||0].join(' / '));
    display(values.disk,s.save_error?'Ошибка записи':s.persistent?'На диске':'Только в памяти');
   }catch(e){
    for(const k of ['policy','opens','failures','body','cdn','timing','udpLoss','disk'])display(values[k],'—');
    display(values.service,'Нет связи с контроллером');
   }
  }
  function refresh(){return Promise.all([control(),live(),feed(subscription)]);}
  async function settings(save){
   try{
    const s=await (save?applyPolicy:preview)(mode.value,profile.value,Number(exit.value));
    if(!s.settings)throw Error();
    display(notice,(s.saved?'Применено. ':'Предпросмотр. ')+modes[s.settings.mode]+', '+profiles[s.settings.profile]+(s.settings.exit?' · выход '+s.settings.exit:' · автовыбор')+', TCP '+s.timeout_ms+' мс'+(s.persistent?'':' · до перезапуска'));
    if(s.saved)await refresh();
   }catch(e){display(notice,'Не удалось выполнить операцию. Проверьте права и настройки.');}
  }
  async function inspect(reset){
   try{
    const r=await (reset?recheck:diagnose)(host.value.trim());
    if(!r.last){display(result,'Введите публичное доменное имя без пути и порта.');return;}
    const v=r.last;
    display(result,(r.cleared?'Решение сброшено. Следующая попытка запустит проверку. ':'')+
     'Правило — '+modes[r.policy]+'. '+(v.Seen?
     'Последний путь — '+(routes[v.Route]||'нет данных')+'. '+(reasons[v.Reason]||'')+
     ' · '+v.DecisionMS+' мс · оценка '+v.Score+'/100 · '+new Date(v.Seen*1000).toLocaleString()+
     (v.Cuts?' · сброс около '+v.LastKB+' КиБ':''):'Истории нет.'));
   }catch(e){display(result,'Нет доступа к диагностике или служба недоступна.');}
  }
  const list=E('div',{},[]), feedback=E('p',{}), entry=E('input',{class:'cbi-input-text',placeholder:'www.example.org',maxlength:253,autocomplete:'off'});
  async function services(fn,h){
   try{
    const r=await fn(h);
    if(!r.services){display(feedback,r.disabled?'Список отключён в конфигурации.':r.invalid?'Проверьте имя и исключения.':'Ошибка записи.');return;}
    display(list,'');
    const names=Object.keys(r.services).sort();
    display(feedback,'Всего сервисов — '+names.length);
    for(const name of names){
     const label=r.services[name]?'До '+new Date(r.services[name]*1000).toLocaleDateString():'Вручную';
     const item=E('span',{style:'overflow-wrap:anywhere'},[]);
     display(item,name);
     list.appendChild(row(item,E('div',{},[E('span',{},label+' '),button('Убрать',()=>services(unreserve,name))])));
    }
   }catch(e){display(feedback,'Проверьте доступ администратора и связь с контроллером.');}
  }
  const check=button('Проверить подписку',()=>feed(testFeed));
  const sync=button('Обновить',()=>{if(window.confirm('Применить проверенные профили? Возможен краткий перерыв VPN.'))return feed(syncFeed);});
  overview.appendChild(E('div',{style:'display:flex;flex-wrap:wrap;gap:.5rem'},[check,sync]));
  const panel=E('div',{class:'cbi-map'},[
   E('h2',{},'Лоцман'),overview,
   E('details',{class:'cbi-section'},[E('summary',{style:'cursor:pointer;font-weight:600'},'Настройки контроллера'),
    row('Режим',mode),row('Профиль',profile),row('Резервный выход',exit),
    E('p',{},'Номера соответствуют порядку выходов в конфигурации. При ручном выборе переключение между выходами отключено.'),
    E('p',{},'Изменения затрагивают новые соединения. Существующие потоки продолжают работу.'),
    button('Предпросмотр',()=>settings(false)),' ',button('Применить',()=>settings(true)),notice]),
   E('details',{class:'cbi-section'},[E('summary',{style:'cursor:pointer;font-weight:600'},'Диагностика домена'),row('Имя',host),
    E('p',{},'Проверка локальных правил и истории без отправки запросов на сайт.'),
    button('Проверить правило',()=>inspect(false)),' ',button('Сбросить решение',()=>inspect(true)),result]),
   E('div',{class:'cbi-section'},[E('h3',{},'Сервисы контроллера'),
    E('p',{},'При выключенном перехвате список не меняет рабочие маршруты. Решения хранятся до 30 дней. Ручное правило относится только к указанному имени. Исключения имеют приоритет. Удаление возвращает автоматический выбор.'),
    row('Домен',entry),button('Показать список',()=>services(listServices)), ' ',
    button('Добавить',()=>services(reserve,entry.value.trim())),feedback,list]),info
  ]);
  poll.add(refresh,10);
  return refresh().then(()=>panel);
 }
});
