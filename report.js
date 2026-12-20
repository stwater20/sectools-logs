'use strict';
function LogReport(rows, descending, formatType, detail=false){
  const tokens=new Map();
  const out=(descending?[...rows].reverse():rows).map(r=>{
    if(!tokens.has(r.src))tokens.set(r.src,'SRC-'+String(tokens.size+1).padStart(3,'0'));
    const obj={time_utc:new Date(r.t).toISOString(),type:r.kind,mark:['一般','注意','警示'][r.level],
      source:r.src==='—'?r.src:tokens.get(r.src),
      result:r.failed?'驗證失敗':/^[1-5]\d\d\b/.test(r.status)?r.status.slice(0,3):r.level?'需確認':'其他',
      reason:r.kind==='win'&&r.reason&&!r.failed?'Windows 事件規則':r.reason};
    if(detail)Object.assign(obj,{source:r.src,action:r.verb,target:r.target.split(/[?#]/,1)[0],result:r.status,reason:r.reason});
    return obj;
  });
  if(formatType==='json')return JSON.stringify(out,null,2);
  const quote=value=>{
    let str=String(value);
    if(/^[\s\u0000-\u001f]*[+=@\-＝＋－＠]/u.test(str))str="'"+str;
    return '"'+str.replace(/"/g,'""')+'"';
  };
  return '\ufeff'+Object.keys(out[0]).join(',')+'\r\n'+out.map(obj=>Object.values(obj).map(quote).join(',')).join('\r\n');
}
// Input is already in chronological order. Both pointers advance at most once per marked time.
function busiestWindow(rows){
  const list=rows.filter(r=>r.level>0);
  let best=null,alerts=0,right=0;
  for(let left=0;left<list.length;left++){
    const start=list[left].t,end=start+300000;
    while(right<list.length&&list[right].t<end){
      if(list[right].level===2)alerts++;
      right++;
    }
    const count=right-left;
    if(!best||count>best.count||(count===best.count&&alerts>best.alerts))best={start,end,count,alerts};
    if(list[left].level===2)alerts--;
  }
  return best;
}
LogReport.busiestWindow=busiestWindow;
if(typeof module!=='undefined')module.exports=LogReport;
