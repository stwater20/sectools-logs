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
if(typeof module!=='undefined')module.exports=LogReport;
