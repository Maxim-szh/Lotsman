// Run with node tests/refresh.cjs from the LuCI project directory.
const fs=require('node:fs'),assert=require('node:assert/strict');
const src=fs.readFileSync('htdocs/luci-static/resources/view/lotsman.js','utf8');
const test=async immediate=>{
 let refresh, initial, button, calls=0, fail=false;
 const doc={
  createTextNode:text=>({nodeType:3,text}),
  createElement:tag=>{
   const el={nodeType:1,children:[],style:{},setAttribute(){},
    appendChild(n){this.children.push(n)},replaceChildren(...args){this.children=args},
    addEventListener(_,fn){this.click=fn}};
   if(tag==='button'&&!button)button=el;return el;
  }
 };
 const rpc={declare:()=>()=>{calls++;if(fail)throw Error('offline');return Promise.resolve({now:30,observer:29,engine:29,mode:1,queue:[0,0,0,0],profile:0,history:[]})}};
 const poll={add(fn){refresh=fn;if(immediate)initial=fn()}};
 const page=new Function('view','rpc','poll','document',src)({extend:x=>x},rpc,poll,doc);
 const rendering=page.render();
 assert.equal(button.disabled,true);
 const repeated=refresh();
 assert.equal(typeof repeated.then,'function');
 if(immediate)assert.equal(initial,repeated);
 const root=await rendering;
 assert.equal(calls,1);
 assert.equal(root.id,'lotsman');
 assert.equal(button.disabled,false);
 fail=true;await button.click();
 assert.match(JSON.stringify(root),/Нет данных/);
 fail=false;await refresh();
 assert.doesNotMatch(JSON.stringify(root),/Нет данных/);
 assert.equal(calls,3);
};
(async()=>{for(const immediate of [true,false])await test(immediate);console.log('PASS immediate, delayed, concurrent, error, recovery')})().catch(err=>{console.error(err.message);process.exitCode=1});
