'use strict';
'require view';
'require rpc';
'require poll';

const api = method => rpc.declare({object:'luci.lotsmanfeed',method,params:[],reject:true});
const status = api('subscription'), check = api('test_feed'), sync = api('sync_feed');
const labels = {
 disabled:'Обновлятор не настроен', idle:'Заданий с момента запуска нет', busy:'Задание выполняется',
 checking:'Идёт проверка', applying:'Идёт обновление', checked:'Проверка пройдена',
 updated:'Синхронизация завершена', failed:'Не удалось завершить задание'
};

return view.extend({
 handleSaveApply:null, handleSave:null, handleReset:null,
 render:function(){
  const output=E('strong',{},'Загрузка…');
  const test=E('button',{class:'cbi-button cbi-button-action',type:'button',click:()=>run(check)},'Проверить подписку');
  const update=E('button',{class:'cbi-button cbi-button-apply',type:'button',click:()=>{
   if(window.confirm('Применить проверенные профили? При изменениях возможен краткий перерыв VPN.'))return run(sync);
  }},'Обновить подписку');
  let pending=false;
  async function run(fn){
   if(pending)return;
   pending=true;
   test.disabled=update.disabled=true;
   try{
    const reply=await fn();
    output.textContent=labels[reply.state]||'Нет данных';
    test.disabled=update.disabled=!['idle','checked','updated','failed'].includes(reply.state);
   }catch(e){output.textContent='Нет доступа или обновлятор недоступен';}
   finally{pending=false;}
  }
  const panel=E('div',{class:'cbi-map'},[
   E('h2',{},'Лоцман · Подписка'),
   E('div',{class:'cbi-section'},[
    E('h3',{},'Последнее ручное задание'),output,
    E('p',{},'Проверка загружает подписку и тестирует изменённые профили без применения.'),
    E('p',{},'Обновление повторно проверяет профили и применяет изменения. Действующие соединения VPN могут прерваться.'),
    test,' ',update
   ])
  ]);
  poll.add(()=>run(status),5);
  return run(status).then(()=>panel);
 }
});
