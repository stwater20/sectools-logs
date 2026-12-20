'use strict';
(() => {
const $ = id => document.getElementById(id);
const node = (tag,cls,text) => {
  const e=document.createElement(tag);if(cls)e.className=cls;
  if(text!=null)e.textContent=text;return e;
};
const btn = (title,run,cls='')=>{const b=node('button',cls,title);b.onclick=run;return b};
const icon = (name)=>{
  const s=document.createElementNS('http://www.w3.org/2000/svg','svg'),u=document.createElementNS(s.namespaceURI,'use');
  u.setAttribute('href','#'+name);s.setAttribute('aria-hidden','true');s.append(u);return s;
};
const format = n=>n.toLocaleString('en-US');
const names={web:'Web',auth:'Linux',win:'Windows',cf:'Cloudflare'};
const levels=['一般','注意','警示'];
const size=20, maxBytes=8*1024*1024;
let data={records:[],total:0,bad:[]}, mode='all', options, currentWorker, cycle=0, busy=false, page=1;
const marks=new Set();
let bookmarksOnly=false;
let ip='', period=null, desc=true, selected=[], timer, returnTo;
const dateStr = t=>new Date(t+(+$('tz').value*60000)).toISOString().slice(0,19).replace('T',' ');
function short(t){return dateStr(t).slice(5,16).replace('-','/')}
function mark(el,val){el.setAttribute('aria-pressed',String(val))}
function visible(el,val){el.hidden=!val}
function notify(text,warning=false){
  $('live').textContent=text;
  visible($('notice'),!!text&&warning);
  if(warning)$('notice').textContent=text;
}
function dialog(title,...children){
  $('modalTitle').textContent=title;$('content').replaceChildren(...children);
  if(!$('modal').open){returnTo=document.activeElement;$('modal').showModal()}
  $('modal').scrollTop=0;
}
function close(){$('modal').close()}
$('dismiss').onclick=close;
$('modal').addEventListener('click',e=>{if(e.target===$('modal')){
  const r=$('modal').getBoundingClientRect();
  if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)close();
}});
$('modal').addEventListener('close',()=>{$('content').replaceChildren();if(returnTo?.isConnected)returnTo.focus({preventScroll:true})});
$('guide').onclick=$('rules').onclick=()=>dialog('格式與判讀方式',$('helpBody').content.cloneNode(true));
function statsList(pairs){
  const dl=node('dl','facts');
  for(const [k,v] of pairs)dl.append(node('dt','',k),node('dd','',v));
  return dl;
}
function resetFilters(){
  bookmarksOnly=false;
  $('query').value='';$('flag').value='all';$('kind').value='all';ip='';period=null;page=1;
}
function status(){
  $('sample').value=mode;
  $('quality').textContent=busy?'正在本機解析…':!data.total?'尚未匯入':'已解析 '+format(data.records.length)+' / '+format(data.total)+' 筆'+(data.bad.length?' · 查看略過原因':' · 摘要');
  $('quality').classList.toggle('error',!!data.bad.length);
  $('quality').disabled=!data.total||busy;
  $('export').disabled=!selected.length||busy;
  $('erase').disabled=!data.total&&!busy;
}
function cancel(){
  cycle++;currentWorker?.terminate();currentWorker=null;busy=false;
}
function fail(message){
  cancel();status();notify(message+(data.total?' 原資料仍保留。':''),true);
}
function decode(buf){
  const b=new Uint8Array(buf);
  const enc=b[0]===255&&b[1]===254?'utf-16le':b[0]===254&&b[1]===255?'utf-16be':'utf-8';
  try{return new TextDecoder(enc,{fatal:true}).decode(b)}
  catch{if(enc==='utf-8')return new TextDecoder('big5',{fatal:true}).decode(b);throw Error('字元編碼不支援')}
}
async function load(source,next,opts={year:new Date().getFullYear(),offset:480}){
  cancel();notify('');busy=true;status();const id=cycle;
  try{
    const text=source[0] instanceof File?await Promise.all(source.map(async f=>decode(await f.arrayBuffer()))):source;
    if(id!==cycle)return;
    if(text.reduce((n,s)=>n+new TextEncoder().encode(s).length,0)>maxBytes){fail('解碼後的文字超過 8 MiB，請分批匯入。');return}
    const w=currentWorker=new Worker('./processor.js');
    w.onerror=e=>{if(id===cycle){e.preventDefault();fail('無法啟動本機解析。請確認瀏覽器支援 Web Worker 並以 HTTPS 開啟。')}};
    w.onmessage=e=>{
      if(id!==cycle)return;
      if(e.data.error){fail(e.data.error);return}
      if(!e.data.total){fail('沒有可分析的內容。請選擇有事件的文字檔。');return}
      cancel();marks.clear();data=e.data;mode=next;options=opts;desc=true;
      resetFilters();render();
      notify(data.records.length?'成功解析 '+format(data.records.length)+' 筆事件。':'未辨識出可用事件。請查看解析摘要與支援格式。',!data.records.length);
      if(data.bad.length&&!data.records.length)quality();
    };
    w.postMessage({files:text,options:opts});
  }catch{if(id===cycle)fail('無法讀取資料。請使用 UTF-8、Big5 或含 BOM 的 UTF-16 文字檔。')}
}
function exampleChange(){
  const next=$('sample').value;
  if(next==='active')return;
  if(mode==='active'&&data.total&&!confirm('切換範例會清除已匯入的日誌，確定繼續嗎？')){$('sample').value=mode;return}
  load(exampleFiles(next),next);
}
$('sample').onchange=exampleChange;
$('erase').onclick=()=>{
  if(mode==='active'&&data.total&&!confirm('清除這個分頁中的所有事件與篩選？'))return;
  cancel();marks.clear();mode='active';data={records:[],total:0,bad:[]};resetFilters();render();notify('已清除資料');
};
$('choose').onclick=()=>$('file').click();
$('file').onchange=()=>{const files=[...$('file').files];$('file').value='';if(files.length)importer(files)};
function importer(files){
  if(files&&(files.length>8||files.reduce((n,f)=>n+f.size,0)>maxBytes)){notify('一次最多 8 個檔案，合計不可超過 8 MiB。',true);return}
  if(files?.some(f=>/\.(?:evtx|gz|zip|xz|bz2|7z)$/i.test(f.name))){notify('請先解壓縮，或將 EVTX 匯出為 XML 或 CSV。',true);return}
  const body=node('div'),area=node('textarea'),note=node('p','subtle',mode==='active'&&data.total?'此次匯入會取代目前所有資料。':'匯入後取代範例。每次最多 30,000 筆，不上傳或儲存。');
  if(files){
    const listing=node('ul','fileList');
    files.forEach(f=>listing.append(node('li','',f.name+' · '+format(Math.ceil(f.size/1024))+' KiB')));
    body.append(listing);
  }else{
    area.placeholder='在這裡貼上文字日誌、JSON、CSV 或 XML…';
    area.setAttribute('aria-label','日誌文字');area.spellcheck=false;
    for(const key of ['data-gramm','data-gramm_editor','data-enable-grammarly'])area.setAttribute(key,'false');
    area.setAttribute('autocomplete','off');area.setAttribute('autocorrect','off');area.setAttribute('autocapitalize','off');area.inputMode='text';
    body.append(area);
  }
  const controls=node('div','mGrid');
  const la=node('label','','缺少時區時，套用'),lb=node('label','','缺少年份時，套用');
  const zone=$('tz').cloneNode(true);zone.removeAttribute('id');zone.removeAttribute('aria-label');zone.value='480';
  const yr=node('input');yr.type='number';yr.min=1970;yr.max=2099;yr.value=new Date().getFullYear();yr.required=true;
  la.append(zone);lb.append(yr);controls.append(la,lb);
  const ok=btn('開始分析',()=>{
    if(!yr.reportValidity())return;
    if(!files&&(!area.value.trim()||new TextEncoder().encode(area.value).length>maxBytes)){
      area.setCustomValidity('請輸入非空白、8 MiB 以內的資料。');area.reportValidity();return;
    }
    const input=files||[area.value];area.value='';close();
    load(input,'active',{offset:+zone.value,year:+yr.value});
  },'primary');
  area.oninput=()=>area.setCustomValidity('');
  area.onpaste=e=>{
    const incoming=e.clipboardData?.getData('text')||'';
    if(area.value.length-area.selectionEnd+area.selectionStart+incoming.length>maxBytes){
      e.preventDefault();area.setCustomValidity('貼上的內容超過 8 MiB，請拆分後重新貼上。');area.reportValidity();
    }
  };
  const actions=node('div','mActions');actions.append(btn('取消',close),ok);
  body.append(note,controls,actions);dialog(files?'確認匯入':'貼上日誌',body);
  if(!files)area.focus();
}
$('pasteOpen').onclick=()=>importer();
window.addEventListener('dragover',e=>{if(e.dataTransfer.types.includes('Files')){
  e.preventDefault();$('drop').classList.add('drag');
}});
window.addEventListener('dragleave',e=>{if(!e.relatedTarget)$('drop').classList.remove('drag')});
window.addEventListener('drop',e=>{
  e.preventDefault();$('drop').classList.remove('drag');
  if(e.dataTransfer.files.length&&!$('modal').open)importer([...e.dataTransfer.files]);
});
function quality(){
  const a=node('div');
  a.append(statsList([['輸入筆數',format(data.total)],['成功解析',format(data.records.length)],['已略過',format(data.total-data.records.length)],['時間補值',data.naive?'缺時區時採用 '+(options.offset?'台北 UTC+8':'UTC'):'無需補時區'],['年份補值',data.yearless?'無年份時使用 '+options.year:'無需補年份']]));
  if(data.bad.length){
    a.append(node('h3','','略過原因（最多列出前 10 筆）'));
    data.bad.forEach(b=>a.append(node('p','subtle','第 '+(b.file+1)+' 份 · 第 '+b.index+' 筆　'+b.issue)));
  }
  a.append(node('p','subtle','依各檔案非空白紀錄計算，CSV 不含標題列。JSON 陣列按物件、XML 按事件計數。'),btn('支援格式與判讀規則',$('guide').onclick));
  dialog('解析摘要',a);
}
$('quality').onclick=quality;
function matches(r,flag){
  if(flag==='all')return true;
  if(flag==='fail')return r.failed;
  if(flag==='burst')return r.failed&&r.level===2;
  if(flag==='attention')return r.level>0;
  if(flag==='4xx'||flag==='5xx')return (r.kind==='web'||r.kind==='cf')&&r.status.startsWith(flag[0]);
  return r.level===+flag;
}
function selectFlag(flag){
  $('flag').value=$('flag').value===flag?'all':flag;page=1;render();
}
function selectIP(value){ip=value===ip?'':value;page=1;render()}
function setPeriod(range){period=period&&range&&period.start===range.start&&period.end===range.end?null:range;page=1;render()}
function metrics(base){
  $('metrics').replaceChildren();
  const counts=[0,0,0];for(const r of base)counts[r.level]++;
  ['全部事件',...levels].forEach((text,i)=>{
    const f=i===0?'all':String(i-1);
    const el=btn('',()=>selectFlag(f),'metric l'+(i-1));
    const label=node('span','',text);
    el.append(label,node('strong','',format(i?counts[i-1]:base.length)));mark(el,$('flag').value===f);
    $('metrics').append(el);
  });
}
function timeline(a){
  const chart=$('graph');chart.replaceChildren();
  const small=matchMedia('(max-width:620px)').matches;
  visible($('timeOff'),!!period);
  const peak=window.LogReport.busiestWindow(a);
  visible($('peak'),!!peak&&!period);
  $('tipText').textContent=period&&period.count?'已選擇 5 分鐘高峰時段':'點選直條篩選時段';
  $('peak').onclick=null;
  if(peak&&!period){
    const total=a.reduce((n,row)=>n+Number(row.t>=peak.start&&row.t<peak.end),0);
    $('peak').textContent='定位高峰 · 5 分鐘內 '+format(peak.count)+' 筆注意與警示';
    $('tipText').textContent='共 '+format(total)+' 筆事件';
    visible($('tipText'),true);
    $('peak').title=dateStr(peak.start)+' 起，注意 '+(peak.count-peak.alerts)+' 筆、警示 '+peak.alerts+' 筆。點選查看同時段事件。';
    $('peak').onclick=()=>{setPeriod(peak);$('events').scrollIntoView({block:'start'});};
  }
  if(!a.length){$('span').textContent='';chart.append(node('p','muted','沒有相符的時段'));return}
  const start=a[0].t,end=a[a.length-1].t;
  $('span').textContent=short(start)+' — '+(short(end).slice(0,5)===short(start).slice(0,5)?short(end).slice(6):short(end));
  const bins=small?30:54;
  const span=end-start;
  const step=[1000,2000,5000,10000,15000,30000,60000,120000,180000,300000,600000,900000,1800000,3600000,7200000,10800000,21600000,43200000,86400000,172800000,604800000,2592000000,31536000000].find(x=>x>span/bins)||Math.ceil((span+1)/bins);
  const origin=Math.floor((start+ +$('tz').value*60000)/step)*step- +$('tz').value*60000;
  const n=Math.floor((end-origin)/step)+1;
  const bars=Array.from({length:n},()=>[0,0,0]);
  a.forEach(r=>bars[Math.floor((r.t-origin)/step)][r.level]++);
  const max=Math.max(...bars.map(b=>b[0]+b[1]+b[2]));
  const ymax=max<4?max:Math.ceil(max/4)*4;
  const grid=node('div','grid');
  for(let j=0;j<=(ymax<4?ymax:4);j++){
    const y=(ymax<4?j:j*ymax/4);
    const line=node('span','gridline',format(y));line.style.bottom=(y/ymax*100)+'%';grid.append(line);
  }
  const columns=node('div','columns');
  const tip=node('div','tip');tip.hidden=true;
  const detail=t=>step>=86400000?dateStr(t).slice(0,10):step<60000?dateStr(t).slice(5):short(t);
  bars.forEach((counts,i)=>{
    const l=origin+i*step,r=l+step;
    const action=btn('',()=>setPeriod({start:l,end:r}),'bar');
    counts.forEach((v,j)=>{
      const part=node('span','segment l'+j);
      part.style.height=100*v/ymax+'%';action.append(part);
    });
    const sum=counts.reduce((x,y)=>x+y,0);
    const desc=detail(l)+' – '+detail(r-1)+'  ·  '+format(sum)+' 筆';
    const body=levels.map((k,j)=>k+' '+format(counts[j])).join('   ');
    action.setAttribute('aria-label',desc+'，'+body);
    action.disabled=!sum;
    if(!period&&peak&&peak.start<r&&peak.end>l&&counts[1]+counts[2])action.classList.add('highlight');
    if(period)action.classList.toggle('dim',period.start>=r||period.end<=l);
    action.onmouseenter=action.onfocus=()=>{
      tip.replaceChildren(node('strong','',desc),node('span','',body));tip.hidden=false;
      const x=(i+.5)*columns.offsetWidth/bars.length;
      tip.style.left=Math.max(-18,Math.min(x-tip.offsetWidth/2,columns.offsetWidth-tip.offsetWidth+8))+'px';
    };
    action.onmouseleave=action.onblur=()=>tip.hidden=true;
    columns.append(action);
  });
  const axis=node('div','axis');
  const ticks=Math.min(n,small?3:6);
  for(let i=0;i<ticks;i++){
    const when=origin+Math.round(i*(n-1)/Math.max(1,ticks-1))*step;
    let s=span>=31536000000?dateStr(when).slice(0,7):span>=86400000?short(when).slice(0,5):dateStr(when).slice(11,step>=60000?16:19);
    axis.append(node('span','',s));
  }
  grid.append(columns,axis,tip);chart.append(grid);
}
function sources(rows){
  const tally=new Map();
  for(const r of rows)if(r.src!=='—')tally.set(r.src,(tally.get(r.src)||0)+1);
  $('addresses').textContent=format(tally.size)+' 個來源';$('sources').replaceChildren();visible($('ipOff'),!!ip);
  const top=[...tally].sort((a,b)=>b[1]-a[1]).slice(0,5);
  if(!top.length){$('sources').append(node('p','muted','沒有可用的來源欄位'));return}
  top.forEach(([src,n],i)=>{
    const b=btn('',()=>selectIP(src),'source');mark(b,src===ip);
    const gauge=node('span','gauge'),fill=node('span');
    fill.style.width=n/top[0][1]*100+'%';gauge.append(fill);
    const label=node('span','host',src);label.title=src;
    b.append(node('span','rank',String(i+1).padStart(2,'0')),label,gauge,node('b','',format(n)));
    $('sources').append(b);
  });
}
function inspect(r){
  const box=node('div');
  const summary=node('div','detail l'+r.level);summary.append(node('b','',levels[r.level]),node('span','',r.reason||'未命中注意或警示規則'));
  box.append(summary,statsList([['時間',dateStr(r.t)+($('tz').value==='0'?' UTC':' 台北')],['資料位置','第 '+(r.file+1)+' 份 · 第 '+r.index+' 筆'],['類型',names[r.kind]],['來源',r.src],['動作',r.verb],['目標',r.target],['結果',r.status]]));
  const fold=node('details');fold.append(node('summary','','查看事件原文（可能含敏感資訊）'),node('pre','',r.raw));box.append(fold);
  const actions=node('div','mActions');
  const pivot=(byIp)=>{
    close();resetFilters();
    if(byIp)ip=r.src;
    else period={start:r.t-300000,end:r.t+300001};
    render();
  };
  const bookmark=btn(marks.has(r)?'移除書籤':'加入書籤',()=>{
    if(marks.has(r))marks.delete(r);else marks.add(r);
    if(!marks.size)bookmarksOnly=false;
    bookmark.textContent=marks.has(r)?'移除書籤':'加入書籤';
    mark(bookmark,marks.has(r));render();
  });
  mark(bookmark,marks.has(r));actions.append(bookmark);
  if(r.src!=='—')actions.append(btn('只看此來源',()=>pivot(true)));
  actions.append(btn('查看前後 5 分鐘',()=>pivot(false),'primary'));
  box.append(actions);dialog('事件詳情',box);
}
function table(){
  const n=selected.length,last=Math.max(1,Math.ceil(n/size));page=Math.min(page,last);
  const start=(page-1)*size,end=Math.min(start+size,n),body=$('rows');
  body.replaceChildren();$('count').textContent=format(n);
  $('sort').textContent='時間 '+(desc?'↓':'↑');$('sortBy').setAttribute('aria-sort',desc?'descending':'ascending');
  for(let i=start;i<end;i++){
    const r=selected[desc?n-1-i:i];
    const row=node('tr');
    if(marks.has(r)){row.classList.add('marked');row.setAttribute('aria-label','已加書籤的事件');}
    const td=(txt,cls='')=>{const c=node('td',cls,txt);row.append(c);return c};
    td().append(node('span','badge l'+r.level,levels[r.level]));
    const timeCell=td(dateStr(r.t).slice(5),'mono');timeCell.title=dateStr(r.t);
    td(names[r.kind],'kind '+r.kind);
    const source=td(null,'mono');
    source.append(btn(r.src,e=>{e.stopPropagation();selectIP(r.src)},'plain'));
    source.firstChild.disabled=r.src==='—';source.title=r.src;
    td(r.verb,'mono');td(r.target.split(/[?#]/,1)[0],'target');
    td(r.status,'status l'+r.level);
    const more=btn('',()=>inspect(r),'plain');more.setAttribute('aria-label','查看事件 '+(i+1));more.append(icon('arrow'));
    td().append(more);
    row.onclick=e=>{if(!e.target.closest('button'))inspect(r)};
    body.append(row);
  }
  $('range').textContent=n?format(start+1)+' – '+format(end)+' / '+format(n)+' 筆':'0 筆';
  $('page').textContent=page+' / '+last;$('prev').disabled=page===1;$('next').disabled=page>=last;
  visible($('empty'),!n);
  $('empty').textContent=n?'':data.total?'沒有相符事件，請調整篩選條件或檢查解析摘要。':'拖曳檔案、貼上文字，或從上方選擇範例。';
}
function render(){
  const q=$('query').value.toLowerCase().trim(),f=$('flag').value,k=$('kind').value;
  const subset=data.records.filter(r=>(!bookmarksOnly||marks.has(r))&&(k==='all'||k===r.kind)&&(!q||r.raw.toLowerCase().includes(q)||r.status.toLowerCase().includes(q)||r.reason.toLowerCase().includes(q)));
  const inTime=r=>!period||r.t>=period.start&&r.t<period.end;
  const withIP=r=>!ip||r.src===ip;
  const flagged=subset.filter(r=>matches(r,f));
  selected=flagged.filter(r=>inTime(r)&&withIP(r));
  metrics(subset.filter(r=>inTime(r)&&withIP(r)));timeline(flagged.filter(withIP));sources(flagged.filter(inTime));
  visible($('markBar'),marks.size>0);
  $('saved').textContent=(bookmarksOnly?'顯示全部':'只看書籤')+' · '+format(marks.size);
  mark($('saved'),bookmarksOnly);
  const pills=$('active');pills.replaceChildren();
  if(ip)pills.append(btn(ip+'  ×',()=>selectIP('')));
  if(period?.count){
    const n=selected.filter(r=>r.level>0).length;
    pills.append(node('span','peakInfo','時段內共 '+format(selected.length)+' 筆，含 '+format(n)+' 筆注意與警示'));
  }
  if(period)pills.append(btn(dateStr(period.start)+' ～ '+dateStr(period.end-1)+'  ×',()=>setPeriod(null)));
  visible(pills,!!(period||ip));table();status();
  $('live').textContent='符合條件 '+format(selected.length)+' 筆';
}
$('saved').onclick=()=>{
  const next=!bookmarksOnly;resetFilters();bookmarksOnly=next;render();
};
$('clearMarks').onclick=()=>{
  if(!confirm('要清空這份日誌的所有事件書籤嗎？'))return;
  marks.clear();bookmarksOnly=false;page=1;render();
};
$('query').oninput=()=>{clearTimeout(timer);timer=setTimeout(()=>{page=1;render()},125)};
$('reset').onclick=()=>{resetFilters();render()};
$('timeOff').onclick=()=>setPeriod(null);$('ipOff').onclick=()=>selectIP('');
$('kind').onchange=$('flag').onchange=()=>{page=1;render()};
$('tz').onchange=render;
$('sort').onclick=()=>{desc=!desc;page=1;table()};
function turn(d){page+=d;table();$('events').scrollIntoView({block:'start'})}
$('prev').onclick=()=>turn(-1);$('next').onclick=()=>turn(1);
matchMedia('(max-width:620px)').addEventListener('change',render);
$('export').onclick=()=>{
  clearTimeout(timer);render();if(!selected.length)return;
  const box=node('div'),label=node('label','opt'),check=node('input');check.type='checkbox';
  label.append(check,'包含來源、帳號、路徑與動作等可識別欄位');
  const info=node('p','subtle','預設以代號取代來源，只保留 UTC 時間、類型、標記、概略結果與判讀原因。匯出不含原文，但精確時間仍可能識別事件，分享前請複查。');
  const alert=node('p','error','勾選後會包含識別資訊，請勿公開分享。網址查詢參數仍會移除。');alert.hidden=true;
  check.onchange=()=>{alert.hidden=!check.checked};
  const save=(formatType)=>{
    const file=window.LogReport(selected,desc,formatType,check.checked);
    const url=URL.createObjectURL(new Blob([file],{type:formatType==='csv'?'text/csv;charset=utf-8':'application/json'}));
    const a=node('a');a.download='sectools-'+(check.checked?'detail-':'masked-')+new Date().toISOString().slice(0,10)+'.'+formatType;
    a.href=url;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);close();
  };
  const actions=node('div','mActions');actions.append(btn('下載 JSON',()=>save('json')),btn('下載 CSV',()=>save('csv'),'primary'));
  box.append(node('p','',(bookmarksOnly?'將書籤中符合條件的 ':'將目前篩選的 ')+format(selected.length)+' 筆事件匯出（包含所有頁面）。'),info,label,alert,actions);dialog('匯出事件',box);
};
load(exampleFiles('all'),'all');
})();
