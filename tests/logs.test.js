'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {parse} = require('../parser.js');
const examples = require('../samples.js');
const report = require('../report.js');
const ts='2026-01-03T10:11:12.000Z';
const clf='192.0.2.55 - - [03/Jan/2026:18:11:12 +0800] "POST /api?id=private HTTP/1.1" 401 0';
const login='Jan  3 18:11:12 host1 sshd[8]: Failed password for sample from 192.0.2.55 port 45132 ssh2';
const win='Id,TimeCreated,TargetUserName,IpAddress\n4625,2026/1/3 下午 06:11:12,sam,192.0.2.55';
const cf={ClientIP:'203.0.113.10',EdgeResponseStatus:200,EdgeStartTimestamp:ts,ClientRequestPath:'/news'};
const read=(...files)=>parse(files,{year:2026,offset:480});
test('deterministic examples, counts and chronology',()=>{
  for(const family of ['all','win','web','auth','cf']){
    const d=read(...examples(family));
    assert.equal(d.bad.length,0);assert.equal(d.total,d.records.length);
    assert(d.records.length>100);
    assert(d.records.every((r,i)=>i===0||r.t>=d.records[i-1].t));
    if(family==='all'){assert.equal(d.total,1626);assert.equal(new Set(d.records.map(r=>r.kind)).size,4);assert(d.bursts>0)}
    else assert(d.records.every(r=>r.kind===family));
  }
});
test('four formats collapse to one UTC instant including traditional and local dates',()=>{
  const d=read(clf,login,win,JSON.stringify(cf));
  assert.equal(d.total,4);assert.equal(d.records.length,4);
  assert(d.records.every(r=>r.t===Date.parse(ts)));
  assert.equal(d.naive,2);assert.equal(d.yearless,1);
  assert.equal(d.records[2].status,'登入失敗');
});
test('Web log variants, IPv6, bad dates and zero-byte responses',()=>{
  const d=read([clf, 'example.test '+clf.replace('192.0.2.55','2001:db8::1').replace('401 0','503 -')+' "-" "A/B"',clf.replace('03/Jan','31/Feb'),'truncated'].join('\n'));
  assert.deepEqual(d.records.map(r=>[r.src,r.status,r.level]),[['192.0.2.55','401',1],['2001:db8::1','503',2]]);
  assert.equal(d.bad.length,2);
});
test('Windows Event XML / namespace / native timestamp precision / metadata entities',()=>{
  const item='<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID Qualifiers="0">4625</EventID><TimeCreated SystemTime="2026-01-03T10:11:12.1234567Z" /><Computer>WIN-LAB</Computer></System><EventData><Data Name="IpAddress">192.0.2.55</Data><Data Name="TargetUserName">me&amp;you</Data></EventData></Event>';
  const d=read('<?xml version="1.0"?><Events>'+item+item.replace('4625','4624')+'</Events>');
  assert.equal(d.records.length,2);assert.equal(d.records[0].target,'me&you');assert.equal(d.records[0].t,Date.parse(ts)+123);
  assert.equal(d.records[1].status,'登入成功');assert.equal(d.records[1].src,'192.0.2.55');
  assert.throws(()=>read('<!DOCTYPE Events><Events>'+item+'</Events>'),/DTD/);
});
test('PowerShell and Event Viewer CSV with quoted line breaks, commas and quotes',()=>{
  const w='Level,Date and Time,Source,Event ID,Description\r\nInformation,1/3/2026 6:11:12 PM,Microsoft-Windows-Security-Auditing,4625,"Example, ""name""\r\nSource Network Address: 192.0.2.1"';
  const d=read(w, '層級,日期及時間,來源,事件識別碼\n警告,2026/1/3 下午 06:11:12,app,78');
  assert.equal(d.records.length,2);assert.equal(d.records[0].src,'192.0.2.1');
  assert.equal(d.records[1].level,1);
  assert.throws(()=>read(w.slice(0,-1)),/引號/);
});
test('Cloudflare aligns JSON array, CSV and JSONL nanosecond timestamps',()=>{
  const csv='ClientIP,EdgeStartTimestamp,EdgeResponseStatus,SecurityAction\n203.0.113.10,'+Date.parse(ts)+'000000,403,block';
  const obj=JSON.stringify(cf);
  const d=read(csv,obj+'\n'+obj,JSON.stringify([cf,cf]));
  assert.equal(d.records.length,5);
  assert(d.records.every(r=>r.t===Date.parse(ts)));
  assert.equal(d.records[0].level,1);
});
test('rolling failure counts across files including exact 300 second boundary',()=>{
  const d=read(login,login,login,win,login.replace('18:11:12','18:16:12'),login.replace('18:11:12','18:16:13'));
  assert.equal(d.bursts,1);assert.equal(d.records[4].level,2);assert.equal(d.records[5].level,1);
  assert.equal(read(...Array(8).fill(win.replace(',192.0.2.55',',-'))).bursts,0);
});
test('default export masks source, target, account and request parameters',()=>{
  for(const fmt of ['csv','json']){
    const data=read(clf,win,login);
    const masked=report(data.records,false,fmt,false);
    assert.doesNotMatch(masked,/192\.0|sample|sam|private|api\?/);assert.match(masked,/SRC-001/);assert.doesNotMatch(masked,/SRC-002/);
    const full=report(data.records,false,fmt,true);
    assert.match(full,/192\.0/);assert.doesNotMatch(full,/private/);
  }
});
test('formula-safe CSV, literal markup and Cloudflare text treated as untrusted',()=>{
  const d=read(JSON.stringify({...cf,ClientRequestPath:'=1+2',ClientRequestMethod:'<html>',SecurityAction:'+formula'}));
  const full=report(d.records,false,'csv',true);
  assert(full.includes("'=1+2"));assert(full.includes('<html>'));
  assert(!report(d.records,false,'csv').includes('formula'));
});
test('resource bounds, unsupported binary and diagnostic sample cap',()=>{
  assert.throws(()=>read('foo\0bar'),/二進位/);
  assert.throws(()=>read('unknown\n'.repeat(30001)),/30,000/);
  const d=read('n/a\n'.repeat(12)+'A'.repeat(40000));
  assert.equal(d.bad.length,10);assert.equal(d.total,13);assert.equal(d.records.length,0);
});
test('static shell and browser code cannot transmit or persist input',()=>{
  const readFile=p=>fs.readFileSync(path.join(__dirname,'..',p),'utf8');
  const page=readFile('index.html');
  assert.match(page,/connect-src 'none'/);assert.match(page,/form-action 'none'/);
  for(const src of page.matchAll(/<script src="\.\/([^"]+)"/g))assert(readFile(src[1]));
  const app=readFile('app.js');
  for(const id of app.matchAll(/\$\('([a-zA-Z]+)'\)/g))assert(page.includes('id="'+id[1]+'"'),id[1]);
  for(const file of ['app.js','processor.js','parser.js','report.js','samples.js']){
    assert.doesNotMatch(readFile(file),/innerHTML|eval\(|document\.write\(|XMLHttpRequest|fetch\(|sendBeacon|localStorage|sessionStorage|indexedDB|new WebSocket/);
  }
});

test('sliding peak crosses clock boundaries, excludes the right edge and ignores routine events',()=>{
  const rows=[[0,0],[299000,1],[301000,2],[302000,0],[599000,1]].map(([t,level])=>({t,level}));
  assert.deepEqual(report.busiestWindow(rows),{start:299000,end:599000,count:2,alerts:1});
  assert.equal(report.busiestWindow([{t:0,level:0}]),null);
});
test('peak prefers more alerts then earliest time, including simultaneous events',()=>{
  const rows=[[0,1],[0,1],[310000,2],[310000,2],[620000,2],[620000,2]].map(([t,level])=>({t,level}));
  assert.deepEqual(report.busiestWindow(rows),{start:310000,end:610000,count:2,alerts:2});
});
