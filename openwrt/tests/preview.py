"""Generate an isolated fixture for testing the LuCI view without credentials."""
from pathlib import Path
import sys
view=Path(__file__).resolve().parents[1]/'htdocs/luci-static/resources/view/lotsman.js'
out=Path(sys.argv[1])
out.write_text('''<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><style>body{background:#fff;font:15px system-ui;color:#192f43;padding:9px}#lotsman{--ok:#098066!important;--warn:#a75509!important;--bad:#bf343d!important}</style><main></main><script>
const now=Math.floor(Date.now()/1000);
const data={now,engine:now-5,observer:now-1,mode:1,changed:now-90,rules:42,synced:1,dns:1,profile:0,queue:[2,1,1,0],assets:2,oldest:10,since:now-86400,history:Array.from({length:288},(_,i)=>[Math.floor(now/300)-287+i,i%5,i%3,0,i%2,i%4===0?1:0,0,i%4===0?1:0,i%4===0?10:0,i%4===0?10:0,i%4===0?1:0,i%5,0,0])};
data.stages=Array.from({length:200},(_,i)=>[Math.floor(now/300),1+i%8,i*17]);

data.control_wait=37;
data.options='5:8:1:2:1';data.effective=[now-10,6,9];
data.stages.push([Math.floor(now/300),9,870]);
let update,fail=false;
const L={hasViewPermission:()=>true};
const rpc={declare:c=>c.method==='status'?()=>fail?Promise.reject():Promise.resolve(data):async v=>{if(c.method==='set_limits'){data.options=v;return {saved:true}}data.profile=['fast','balanced','careful'].indexOf(v);return {saved:true}}},view={extend:x=>x},poll={add:f=>{update=f;f();},remove:()=>{}};
const page=(function(){\n'''+view.read_text()+'''
})();
page.render().then(async root=>{
 document.querySelector('main').append(root);
 function check(cond){if(!cond)throw Error('assert');}
 check(root.textContent.includes('37 с по таймеру'));
 check(root.querySelectorAll('.lm-bin').length===12);
 const [period,profile]=root.querySelectorAll('select');
 period.value='288';period.dispatchEvent(new Event('change'));
 profile.value='1';profile.dispatchEvent(new Event('change'));
 root.querySelector('.lm-major').click();await new Promise(r=>setTimeout(r,0));
 check(data.profile===1);
 const connect=root.querySelectorAll('select')[2];
 connect.value='7';connect.dispatchEvent(new Event('change'));
 await update();check(connect.value==='7');
 const button=label=>Array.from(root.querySelectorAll('button')).find(b=>b.textContent===label);
 button('Сохранить параметры').click();await new Promise(r=>setTimeout(r,0));
 check(data.options==='7:8:1:2:1');
 button('Вернуть стандартные').click();check(connect.value==='5'&&data.options==='7:8:1:2:1');
 button('Сохранить параметры').click();await new Promise(r=>setTimeout(r,0));
 check(data.options==='5:8:1:2:1');
 fail=true;await update();check(root.textContent.includes('Нет данных'));
 fail=false;await update();check(root.querySelector('.lm-chart'));
 check(root.textContent.includes("Качество соединения"));
 root.querySelector('details').open=true;
 check(root.scrollWidth<=root.clientWidth+1);
 document.title='PASS';
}).catch(()=>{document.title='FAIL'});
</script>''')
