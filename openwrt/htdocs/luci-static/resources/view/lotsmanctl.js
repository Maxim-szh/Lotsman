'use strict';
'require view';
'require rpc';
'require poll';

const api = (method, params) => rpc.declare({object: 'luci.lotsmanctl', method, params, reject: true});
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
  const info=E('div',{class:'cbi-section'},[
   E('h3',{},'Состояние контроллера'),
   field('service','Версия / резерв'),field('policy','Действующие настройки'),
   field('timing','Тайм-аут TCP / среднее TLS'),
   field('opens','Соединения с выбором пути'),field('failures','Неудачные подключения'),
   field('checks','Проверки / записей в памяти'),field('errors','Сбои при проверке'),
   field('hints','QUIC · проверок / ошибок наблюдения'),field('udp','UDP · потоков / отправлено / получено'),field('udpLoss','UDP · без ответа / ошибок / отброшено'),field('cuts','Сбросы при передаче'),field('disk','Сохранение истории')
  ]);
  const exit=select({0:'Автоматический выбор'}), mode=select(modes), profile=select(profiles), notice=E('p',{}), result=E('p',{});
  const host=E('input',{class:'cbi-input-text',placeholder:'example.org',maxlength:90,autocomplete:'off'});
  let initialized=false;
  async function refresh(){
   try {
    const s=await status(), c=s.counts;
    if(!initialized){
     for(let i=1;i<=s.exit_count;i++)exit.appendChild(E('option',{value:String(i)},'Выход '+i));
     exit.value=String(s.settings.exit||0);mode.value=s.settings.mode;profile.value=s.settings.profile;initialized=true;}
    display(values.service,s.version+' / '+s.transport);
    display(values.policy,modes[s.settings.mode]+' · '+profiles[s.settings.profile]+(s.settings.exit?' · выход '+s.settings.exit:' · автовыбор'));
    display(values.timing,s.timeout_ms+' мс / '+(s.latency_ms?s.latency_ms+' мс':'нет данных'));
    display(values.opens,c.Direct+' напрямую, '+c.Backup+' через резерв');
    display(values.failures,c.Failed);
    display(values.checks,c.Checks+' / '+s.entries);
    display(values.errors,c.Resets+' сбросов, '+c.Timeouts+' тайм-аутов TCP, '+c.TLSStalls+' тайм-аутов TLS');
    display(values.hints,(s.quic_hints||0)+' / '+(s.quic_hint_errors||0));
    display(values.udpLoss,[s.udp_unanswered||0,s.udp_errors||0,s.udp_drops||0].join(' / '));
    display(values.udp,[s.udp_sessions||0,s.udp_tx||0,s.udp_rx||0].join(' / '));
    display(values.cuts,c.Cuts+' всего, '+c.Repeated+' повторных');
    display(values.disk,s.save_error?'Ошибка записи':s.persistent?'На диск':'Только в памяти');
   }catch(e){
    Object.keys(values).forEach(k=>display(values[k],'—'));
    display(values.service,'Нет связи с контроллером');
   }
  }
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
  const panel=E('div',{class:'cbi-map'},[
   E('h2',{},'Лоцман'),info,
   E('div',{class:'cbi-section'},[E('h3',{},'Выбор маршрута'),
    row('Режим',mode),row('Профиль',profile),row('Резервный выход',exit),
    E('p',{},'Номера соответствуют порядку выходов в конфигурации. При ручном выборе переключение между выходами отключено.'),
    E('p',{},'Изменения затрагивают новые соединения. Существующие потоки продолжают работу.'),
    button('Предпросмотр',()=>settings(false)),' ',button('Применить',()=>settings(true)),notice]),
   E('div',{class:'cbi-section'},[E('h3',{},'Диагностика домена'),row('Имя',host),
    E('p',{},'Проверка локальных правил и истории без отправки запросов на сайт.'),
    button('Проверить правило',()=>inspect(false)),' ',button('Сбросить решение',()=>inspect(true)),result])
  ]);
  poll.add(refresh,10);
  return refresh().then(()=>panel);
 }
});
