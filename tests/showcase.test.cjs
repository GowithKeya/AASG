// Static showcase security and behavior regression tests. No backend or live actions.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const html = readFileSync(path.join(__dirname,'..','index.html'),'utf8');
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
function page(hostname){
 const byId=new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(([,id])=>[id,{textContent:'',dataset:{}}]));
 function buttons(name){
  return [...html.matchAll(new RegExp('<button[^>]+data-'+name+'="(\\d+)"','g'))].map(([,value])=>({
   dataset:{[name]:value},setAttribute(key,value){if(key==='aria-pressed')this.pressed=value==='true'},
   addEventListener(type,callback){if(type==='click')this.click=callback}
  }))
 }
 const rules=buttons('rule'),previews=buttons('preview');
 const localLinks=[...html.matchAll(/<a\b[^>]*data-local-action="([^"]+)"[^>]*>/g)].map(m=>({
  href:m[0].match(/href="([^"]+)"/)[1],dataset:{localAction:m[1]}
 }));
 const selectors={'[data-rule]':rules,'[data-preview]':previews,'[data-local-action]':localLinks};
 vm.runInNewContext(scripts[0][1],{location:{hostname},document:{
  getElementById(id){assert.ok(byId.has(id),id);return byId.get(id)},
  querySelectorAll(sel){assert.ok(selectors[sel],sel);return selectors[sel]}
 }});
 return {byId,rules,previews,localLinks};
}
test('six actual rule IDs retain ordered verdicts and exactly one pressed state',()=>{
 const p=page('aasg-agent-firewall.vercel.app');
 const expected=[['permission_denied','BLOCK','block'],['destination_not_allowed','BLOCK','block'],['leak_while_tainted','BLOCK','block'],['always_approve','NEEDS_APPROVAL','approval'],['untrusted_influence_on_sink','NEEDS_APPROVAL','approval'],['default_allow','ALLOW','allow']];
 assert.equal(p.rules.length,6);
 p.rules.forEach((b,i)=>{b.click();assert.equal(p.byId.get('inspector-rule').textContent,expected[i][0]);assert.equal(p.byId.get('inspector-verdict').textContent,expected[i][1]);assert.equal(p.byId.get('inspector-verdict').dataset.state,expected[i][2]);assert.equal(p.rules.filter(x=>x.pressed).length,1)})
});
test('three workbench choices retain matching trace and detail verdicts',()=>{
 const p=page('aasg-agent-firewall.vercel.app');
 assert.equal(p.previews.length,3);
 p.previews.forEach((b,i)=>{b.click();const v=['BLOCK','NEEDS_APPROVAL','ALLOW'][i];const stage=['block','approval','allow'][i];assert.equal(p.byId.get('hero-decision').textContent,v);assert.equal(p.byId.get('hero-node').dataset.state,stage);assert.equal(p.byId.get('hero-decision').dataset.state,stage);assert.equal(p.previews.filter(x=>x.pressed).length,1)})
});
test('public local-service links remain safe and local host rewrite is limited to loopback',()=>{
 const p=page('aasg-agent-firewall.vercel.app');assert.ok(p.localLinks.length>=5);p.localLinks.forEach(a=>assert.equal(a.href,'#local-setup'));
 for(const host of ['localhost','127.0.0.1','::1','[::1]'])page(host).localLinks.forEach(a=>{assert.equal(a.href,a.dataset.localAction==='docs'?'/docs':'http://localhost:8501');assert.equal(a.target,'_blank');assert.equal(a.rel,'noopener')});
});
test('single-file build, unique IDs, internal anchor integrity and no runtime network API',()=>{
 assert.equal((html.match(/<h1[> ]/g)||[]).length,1);
 const ids=[...html.matchAll(/\bid="([^"]+)"/g)].map(m=>m[1]);
 assert.equal(ids.length,new Set(ids).size);
 for(const m of html.matchAll(/href="#([^"]+)"/g)) assert.ok(ids.includes(m[1]),m[1]);
 assert.doesNotMatch(scripts.map(m=>m[1]).join(''),/\b(?:fetch|XMLHttpRequest|WebSocket|sendBeacon)\s*\(/);
 assert.doesNotMatch(html,/<(?:script|img|link)\b[^>]*(?:src|href)="https?:/i);
 assert.match(html,/PREVIEW \/ NO LIVE SYSTEM/);
 assert.match(html,/No action is executed here/);
});
test('scroll enhancement keeps default content available and respects motion preferences',()=>{
 assert.match(html,/id="chapter-progress" aria-hidden="true" hidden/);
 assert.match(html,/IntersectionObserver/);
 assert.match(html,/!reduced.matches/);
 assert.match(html,/prefers-reduced-motion:reduce/);
 assert.doesNotMatch(scripts.map(m=>m[1]).join(''),/addEventListener\(['"]wheel/);
});
