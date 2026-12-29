const fs=require('node:fs'),assert=require('node:assert/strict');
const acl=JSON.parse(fs.readFileSync('root/usr/share/rpcd/acl.d/luci-app-lotsmanfeed.json'))['luci-app-lotsmanfeed'];
assert.deepEqual(acl.read.ubus['luci.lotsmanfeed'],['subscription']);
assert.deepEqual(acl.write.ubus['luci.lotsmanfeed'],['test_feed','sync_feed']);
const calls=[],buttons=[];
let refresh,yes=false;
const E=(tag,attrs,children)=>{const n={tag,attrs,children};if(tag==='button')buttons.push(n);return n};
const rpc={declare:({method})=>async()=>{calls.push(method);return {state:method==='subscription'?'idle':'checking'}}};
const view=new Function('view','rpc','poll','E','window',fs.readFileSync('htdocs/luci-static/resources/view/lotsmanfeed.js','utf8'))({extend:x=>x},rpc,{add:f=>refresh=f},E,{confirm:()=>yes});
(async()=>{
 await view.render();await buttons[0].attrs.click();assert(buttons[1].disabled);
 await refresh();await buttons[1].attrs.click();assert.equal(calls.length,3);
 yes=true;await buttons[1].attrs.click();
 assert.deepEqual(calls,['subscription','test_feed','subscription','sync_feed']);
 console.log('PASS feed ACL, manual check and confirmation');
})().catch(e=>{console.error(e);process.exitCode=1});
