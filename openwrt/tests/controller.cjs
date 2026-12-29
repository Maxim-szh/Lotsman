const fs = require('node:fs'), assert = require('node:assert/strict');
const src=fs.readFileSync('htdocs/luci-static/resources/view/lotsmanctl.js','utf8');
const acl=JSON.parse(fs.readFileSync('root/usr/share/rpcd/acl.d/luci-app-lotsmanctl.json'))['luci-app-lotsmanctl'];
assert.deepEqual(acl.read.ubus['luci.lotsmanctl'],['status','preview']);
assert.deepEqual(acl.write.ubus['luci.lotsmanctl'],['apply','diagnose','recheck']);
let nodes=[],methods=[],refresh,down=false;
const E=(tag,attrs,children)=>{
 const el={tag,attrs,children,textContent:'',appendChild(node){children.push(node)}};
 nodes.push(el);return el;
};
const rpc={declare:({method})=>async(...args)=>{
 methods.push(method);
 if(down)throw Error('offline');
 if(method==='status')return {version:'test',exit_count:6,udp_unanswered:4,udp_errors:2,udp_drops:1,transport:'VPN',settings:{profile:'balanced',mode:'auto'},counts:{Direct:1,Backup:2}};
 if(method==='preview'||method==='apply')return {settings:{mode:args[0],profile:args[1]},saved:method==='apply',timeout_ms:2000};
 return {last:{Seen:0},policy:'auto',cleared:method==='recheck'};
}};
const view=new Function('view','rpc','poll','E',src)({extend:x=>x},rpc,{add:f=>refresh=f},E);
(async()=>{
 await view.render();
 assert(nodes.some(n=>n.children==='Выход 6'));
 assert(nodes.some(n=>n.textContent==='4 / 2 / 1'));
 const buttons=nodes.filter(n=>n.tag==='button');
 assert.equal(buttons.length,4);
 const click=i=>buttons[i].attrs.click();
 await click(0);
 assert.deepEqual(methods,['status','preview']);
 await click(1);
 nodes.find(n=>n.tag==='input').value='example.com';
 await click(2);await click(3);
 assert.deepEqual(methods,['status','preview','apply','status','diagnose','recheck']);
 down=true;await refresh();
 assert(nodes.some(n=>n.textContent==='Нет связи с контроллером'));
 down=false;await refresh();
 assert(nodes.some(n=>n.textContent==='test / VPN'));
 console.log('PASS controller fields, ACL, preview, apply, diagnosis and offline recovery');
})().catch(err=>{console.error(err);process.exitCode=1;});
