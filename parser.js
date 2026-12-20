'use strict';
// Small, bounded parsers for exported text. No document, storage or network access.
const LogParser = (() => {
  const cap = 30000, lineLimit = 32768;
  const M = 'jan feb mar apr may jun jul aug sep oct nov dec'.split(' ');
  const clean = (v,n=500) => String(v ?? '').replace(/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g,' ').trim().slice(0,n);
  function date(v, opt) {
    const s=String(v??'').trim();
    if (/^\d{10}(?:\d{3}){0,3}$/.test(s)) {
      const t=+s.slice(0,13)*(s.length===10?1000:1);
      return t<8640000000000000?t:NaN;
    }
    const w=s.match(/^\/Date\((\d{10,13})(?:[-+]\d{4})?\)\/$/);
    if(w)return date(w[1],opt);
    const a=s.match(/^(\d{1,4})[-/](\d{1,2})[-/](\d{1,4})[T ,]+(?:(上午|下午|AM|PM)\s*)?(\d{1,2}):(\d{2})(?::(\d\d)(?:\.(\d{1,9}))?)?\s*(Z|[+-]\d\d:?\d\d|AM|PM)?$/i);
    if(!a)return NaN;
    let [,y,m,d,pre,h,i,sec='0',sub='',z='']=a;
    if(y.length<4)[y,m,d]=[d,y,m];
    if(y.length!==4||+y<1000||+m<1||+m>12||+d<1||+d>new Date(Date.UTC(+y,+m,0)).getUTCDate()||+i>59||+sec>59||+h>23)return NaN;
    const ap=pre||(/^[AP]M$/i.test(z)?z:'');
    if(ap){
      if(+h<1||+h>12)return NaN;
      h= +h%12+(/PM|下午/i.test(ap)?12:0);
      if(!pre)z='';
    }
    let zone=opt.offset;
    if(/^z$/i.test(z))zone=0;
    else if(z){
      const dig=z.replace(':','');
      if(+dig.slice(1,3)>14||+dig.slice(3)>59)return NaN;
      zone=(+dig.slice(1,3)*60+ +dig.slice(3))*(dig[0]==='-'?-1:1);
    }else opt.naive++;
    return Date.UTC(+y,+m-1,+d,+h,+i,+sec,+(sub+'000').slice(0,3))-zone*60000;
  }
  function web(ip,ts,method,path,status,action){
    const code=String(status??'').trim();
    const blocked=/^(?:block|drop|challenge|managed_challenge|jschallenge|loganddrop|connectionclose)$/i.test(action);
    if(!/^([1-5]\d\d|0)$/.test(code)&&!action)return;
    return {t:ts,src:ip,verb:method||'HTTP',target:path,status:[code,action].filter(Boolean).join(' '),
      level:code>=500?2:code>=400||blocked?1:0, reason:code>=500?'HTTP 5xx 伺服器錯誤':blocked?'邊緣防護攔截或驗證':code>=400?'HTTP 4xx 用戶端錯誤':''};
  }
  function access(s,opt){
    const m=s.match(/^(?:\S+\s+)?(\S+)\s+\S+\s+\S+\s+\[(\d\d?)\/(\w{3})\/(\d{4}):([\d:]+) ([+-]\d{4})\]\s+"((?:[^"\\]|\\.)*)"\s+(\d{3})\s+(\d+|-)(?:\s|$)/);
    if(!m)return;
    const a=m[7].split(' ');
    return web(m[1],date(m[4]+'-'+(1+M.indexOf(m[3].toLowerCase()))+'-'+m[2]+'T'+m[5]+m[6],opt),a[0],a[1],m[8]);
  }
  function auth(s,opt){
    const m=s.match(/^(?:<\d{1,3}>)?(?:([a-z]{3})\s+(\d\d?) (\d\d:\d\d:\d\d)|(\d{4}-\d\d-\d\dT\S+))\s+(\S+)\s+([\w./-]+)(?:\[\d+\])?:\s+(.+)$/i);
    if(!m)return;
    if(!m[4])opt.yearless++;
    const ts=date(m[4]||opt.year+'-'+(1+M.indexOf(m[1].toLowerCase()))+'-'+m[2]+'T'+m[3],opt);
    const msg=m[7], ip=msg.match(/(?:\bfrom |\brhost=|\bfor )(\[?[a-f\d:.]+\]?)(?=\s|$)/i)?.[1]||'';
    const login=/^(?:Failed (?:password|publickey|keyboard-interactive|none)|Invalid user)/i.test(msg)||/authentication failure/i.test(msg);
    const user=msg.match(/(?:\bfor (?:invalid user |user )?|^Invalid user |\buser=)([^\s(]+)/i)?.[1];
    const bad=/error|denied|not in the sudoers|incorrect password|maximum authentication attempts exceeded/i.test(msg);
    return {t:ts,src:ip||m[5],addr:!!ip,verb:m[6],target:user||m[5],status:login?'驗證失敗':/^Accepted /.test(msg)?'登入成功':bad?'拒絕或錯誤':/session opened/.test(msg)?'工作階段開始':/session closed/.test(msg)?'工作階段結束':'系統紀錄',
      failed:login,level:login||bad?1:0,reason:login?'驗證失敗或無效使用者':bad?'驗證服務異常訊息':''};
  }
  function windows(id,t,ip,user,pc,level,provider){
    if(!/^\d{1,8}$/.test(id))return;
    const security=!provider||/security[- ]auditing|安全性稽核|^security$/i.test(provider)||(id==='1102'&&/eventlog/i.test(provider));
    const label=security?({'4624':'登入成功','4625':'登入失敗','4634':'登出','4672':'特殊權限','4740':'帳號鎖定','1102':'清除稽核記錄'})[id]:'';
    const fail=security&&id==='4625', critical=security&&['1102','4740'].includes(id);
    const addr=!!ip&&ip!=='-';
    const l=critical||/^(?:1|2|critical|error|錯誤|重大)$/i.test(level)?2:fail||/^(?:3|warning|警告)$/i.test(level)?1:0;
    return {t,src:addr?ip:pc,addr,verb:'ID '+id,target:(user&&user!=='-')?user:pc,status:label||level||'事件',level:l,failed:fail,reason:l?label||level:''};
  }
  function fields(o){
    const row=Object.create(null);
    for(const key of Object.keys(o))row[key.toLowerCase().replace(/[\s_.-]/g,'')]=o[key];
    return (...keys)=>{
      for(const k of keys){const v=row[k];if(['string','number'].includes(typeof v)&&String(v).trim())return String(v).trim();}
      return '';
    };
  }
  function object(o,opt){
    if(!o||typeof o!=='object'||Array.isArray(o))return;
    const get=fields(o);
    const id=get('eventid','事件識別碼','事件識別碼（id）','事件id','事件識別碼(id)','事件编号','事件識別碼號','id');
    if(id&&!get('edgeresponsestatus','clientrequesturi','rayid','clientip')){
      const msg=get('message','description','訊息','描述');
      return {kind:'win',row:windows(id,date(get('timecreated','systemtime','dateandtime','datetime','日期和時間','日期與時間','日期及時間','時間','時間建立','timestamp'),opt),
        get('ipaddress','sourceip','來源網路位址')||msg.match(/(?:Source Network Address|來源網路位址)[：:]\s*([^\s]+)/i)?.[1],
        get('targetusername','username','使用者名稱','使用者')||msg.match(/(?:Account For Which Logon Failed|登入失敗的帳戶)[\s\S]{0,300}?(?:Account Name|帳戶名稱)[：:]\s*([^\s]+)/i)?.[1],
        get('computer','machinename','computername','電腦','workstationname'),get('level','leveldisplayname','等級','層級'),get('providername','provider','source','來源'))};
    }
    const ip=get('clientip','ip','sourceip');
    if(!ip)return;
    return {kind:'cf',row:web(ip,date(get('edgestarttimestamp','datetime','timestamp','edgestarttime','date'),opt),
      get('clientrequestmethod','method'),get('clientrequesturi','clientrequestpath','path','uri','clientrequesthost'),get('edgeresponsestatus','status','statuscode'),get('securityaction','action','wafaction'))};
  }
  // CSV including RFC 4180 quoted multiline descriptions. Count logical records.
  function csv(s,delimiter,onRow){
    let row=[],v='',q=false,start=0,afterQuote=false;
    for(let i=0;i<=s.length;i++){
      const c=s[i];
      if(i-start>lineLimit||row.length>256)throw Error('CSV 單筆過長或超過 256 欄，請先縮小匯出範圍。');
      if(q){
        if(c==='"'){
          if(s[i+1]==='"'){v+='"';i++}else{q=false;afterQuote=true}
        }else if(c===undefined)throw Error('CSV 引號沒有成對，請確認檔案是否完整。');
        else v+=c;
      }else if(c===delimiter||c==='\n'||c===undefined){
        row.push(v);v='';afterQuote=false;
        if(c!==delimiter){if(s.slice(start,i).trim())onRow(row,s.slice(start,i));row=[];start=i+1}
      }else if(c==='"'&&!v&&!afterQuote)q=true;
      else if(afterQuote&&!/\s/.test(c))throw Error('CSV 引號之後有非分隔字元。');
      else v+=c;
    }
  }
  const xmlUnwrap = str => str.replace(/&(?:amp|lt|gt|quot|apos|#\d{1,7}|#x[a-f\d]{1,6});/gi,s=>{
    const k=s.slice(1,-1);if(!k.startsWith('#'))return ({amp:'&',lt:'<',gt:'>',quot:'"',apos:"'"})[k]||s;
    const n=k[1]==='x'?parseInt(k.slice(2),16):Number(k.slice(1));return n<=1114111?String.fromCodePoint(n):'�';
  });
  // Non-executing reader for Event Viewer text exports, intentionally not a general XML renderer.
  function xml(s,opt,add){
    if(/<!(?:ENTITY|DOCTYPE)\b/i.test(s))throw Error('僅支援不含 DTD 或實體宣告的 Windows 事件 XML。');
    const all=s.replace(/<!--[\s\S]*?-->/g,'').replace(/<\?xml\s[^?]*\?>/ig,'').trim();
    const parts=all.split(/(?=<(?:\w+:)?Event(?=[\s>]))/i,cap+2);
    if(parts.length>cap+1)throw Error('最多解析 30,000 筆。請拆分檔案後再試。');
    if(parts.length<2)throw Error('找不到 Windows Event 節點。請匯出 XML 或 CSV 文字檔。');
    if(parts[0]&&!/^<(?:\w+:)?Events\b[^>]*>\s*$/i.test(parts[0]))add('win',null,parts[0]);
    for(let idx=1;idx<parts.length;idx++){
      let x=parts[idx].trim().replace(/<\/(?:\w+:)?Events>$/i,'').trim();
      if(x.length>lineLimit||!/<\/(?:\w+:)?Event>$/i.test(x)){add('win',null,x);continue}
      const y=x.replace(/<(\/?)\w+:/g,'<$1');
      const get=(r)=>xmlUnwrap((y.match(r)?.[1]||'').trim());
      const id=get(/<EventID\b[^>]*>(\d{1,8})<\/EventID>/i);
      const time=get(/<TimeCreated\b[^>]*?\bSystemTime=["']([^"']+)["']/i);
      const ip=get(/<Data\s+Name=["']IpAddress["']\s*>([^<]*)</i);
      const user=get(/<Data\s+Name=["']TargetUserName["']\s*>([^<]*)</i);
      const pc=get(/<Computer>([^<]*)</i),level=get(/<Level>([^<]*)</i);
      const provider=get(/<Provider\b[^>]*?\bName=["']([^"']+)["']/i);
      add('win',windows(id,date(time,opt),ip,user,pc,level,provider),x);
    }
  }
  function parse(files,options={}){
    const opt={offset:480,year:new Date().getFullYear(),...options,naive:0,yearless:0};
    const records=[],bad=[];let total=0;
    for(const [file,raw] of files.entries()){
      let index=0;
      const add=(kind,r,s)=>{
        if(++total>cap)throw Error('最多解析 30,000 筆。請拆分檔案後再試。');
        index++;
        if(!r||!Number.isFinite(r.t)||s.length>lineLimit){
          if(bad.length<10)bad.push({file,index,issue:s.length>lineLimit?'超過長度上限':r?'時間缺漏或格式錯誤':'格式或必要欄位不符'});
          return;
        }
        const src=clean(r.src,128)||'—';
        records.push({t:r.t,src,addr:r.addr!==false&&src!=='—',verb:clean(r.verb,60)||'—',target:clean(r.target)||'—',status:clean(r.status,80)||'—',level:r.level,reason:r.reason,failed:!!r.failed,kind,file,index,raw:s});
      };
      const fromObj=(o,s)=>{const v=object(o,opt);add(v?.kind,v?.row,s)};
      const s=raw.replace(/^\ufeff/,'').replace(/\r\n?/g,'\n').trim();
      if(!s)continue;
      if(s.includes('\0')||s.startsWith('ElfFile'))throw Error('不支援二進位檔。請先將 EVTX 匯出為 XML 或 CSV。');
      if(s.startsWith('<')&&!/^<\d{1,3}>/.test(s)){xml(s,opt,add);continue}
      if(s.startsWith('[')||s.startsWith('{')){
        let doc;
        try{doc=JSON.parse(s)}catch{}
        if(doc){
          const array=Array.isArray(doc)?doc:Array.isArray(doc.result)?doc.result:[doc];
          if(array.length>cap-total)throw Error('最多解析 30,000 筆。請拆分檔案後再試。');
          for(const v of array){let text='';try{text=JSON.stringify(v)}catch{throw Error('JSON 結構太深。請先匯出扁平事件。')}fromObj(v,text)}
          continue;
        }
      }
      const first=s.substring(0,s.indexOf('\n')<0?s.length:s.indexOf('\n'));
      if(!s.startsWith('{')&&/event[ _-]?id|事件識別碼|事件id|timecreated|edgeresponsestatus|edgestarttimestamp|clientip|date and time|日期[與和]時間/i.test(first)&&!first.includes(' HTTP/')){
        const delim=first.includes('\t')?'\t':first.includes(';')&&!first.includes(',')?';':',';
        let head;
        csv(s,delim,(vals,line)=>{
          if(!head){head=vals;return}
          if(vals.length!==head.length){add('',null,line);return}
          fromObj(Object.fromEntries(head.map((k,i)=>[k,vals[i]])),line);
        });
        continue;
      }
      let start=0,stop;
      while(start<s.length){
        stop=s.indexOf('\n',start);if(stop===-1)stop=s.length;
        const line=s.slice(start,stop).trim();start=stop+1;
        if(!line)continue;
        if(line.length>lineLimit){add('',null,line);continue}
        if(line.startsWith('{')){
          let v;try{v=JSON.parse(line)}catch{}fromObj(v,line);continue;
        }
        const h=access(line,opt);if(h){add('web',h,line);continue}
        add('auth',auth(line,opt),line);
      }
    }
    records.sort((a,b)=>a.t-b.t);
    const queues=new Map();let bursts=0;
    for(const r of records){
      if(!r.failed||!r.addr)continue;
      const q=queues.get(r.src)||{list:[],i:0};queues.set(r.src,q);
      q.list.push(r);
      while(q.list[q.i].t<r.t-300000)q.i++;
      const hits=q.list.length-q.i;
      if(hits>=5){r.level=2;r.reason='同一來源 5 分鐘內出現 '+hits+' 筆驗證失敗訊息';bursts++}
    }
    return {records,bad,total,bursts,naive:opt.naive,yearless:opt.yearless};
  }
  return {parse};
})();
if(typeof module!=='undefined')module.exports=LogParser;
