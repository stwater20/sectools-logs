'use strict';
// Reproducible, fictitious sessions; all hosts use RFC 5737 documentation ranges.
function exampleFiles(type) {
  const ips=['192.0.2.18','203.0.113.42','198.51.100.7','192.0.2.71','203.0.113.8','198.51.100.21','203.0.113.63','192.0.2.123','198.51.100.84','203.0.113.91','203.0.113.24','192.0.2.37'];
  const paths=['/news','/articles/302','/about','/api/search','/dashboard','/static/app.css','/feed','/index.html'];
  const templates={web:[],auth:[],win:['TimeCreated,Id,ProviderName,TargetUserName,IpAddress,Computer'],cf:[]};
  let seed=17;
  function rand(){seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed/4294967296}
  for(let i=0;i<120;i++){
    const wave= (m,s,h)=> h*Math.exp(-(((i-m)/s)**2));
    const n=1+Math.floor(rand()*9+wave(15,9,11)+wave(42,7,20)+wave(70,6,25)+wave(92,9,13)+wave(105,6,9));
    const peak=i>65&&i<75;
    for(let j=0;j<n;j++){
      const kind=['web','auth','win','cf'][Math.floor(rand()*4)];
      const t=new Date(Date.UTC(2026,4,14,1,i,Math.floor(rand()*60)));
      const iso=t.toISOString(),clock=new Date(+t+28800000).toISOString().slice(11,19);
      const problem=rand()<(peak?0.68:0.13);
      const ip=peak&&problem?ips[1]:ips[Math.floor(rand()**1.7*ips.length)];
      const path=paths[Math.floor(rand()*paths.length)],status=problem?(rand()<(peak?0.6:0.2)?503:404):200;
      const user=['emily','jack','alice','dev'][Math.floor(rand()*4)];
      if(kind==='web')templates.web.push(ip+' - - [14/May/2026:'+clock+' +0800] "GET '+path+' HTTP/1.1" '+status+' 1320 "-" "Example Browser"');
      if(kind==='auth')templates.auth.push(iso+' edge-02 sshd[218]: '+(problem?'Failed password':'Accepted publickey')+' for '+user+' from '+ip+' port 41022 ssh2');
      if(kind==='win')templates.win.push([iso,problem?4625:4624,'Microsoft-Windows-Security-Auditing',user,ip,'LAB-WIN'].join(','));
      if(kind==='cf')templates.cf.push(JSON.stringify({EdgeStartTimestamp:iso,ClientIP:ip,ClientRequestMethod:'GET',ClientRequestPath:path,EdgeResponseStatus:status,SecurityAction:status===404?'block':'allow'}));
    }
  }
  return Object.keys(templates).filter(k=>type==='all'||k===type).map(k=>templates[k].join('\n'));
}
if(typeof module!=='undefined')module.exports=exampleFiles;
