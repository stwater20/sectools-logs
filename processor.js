'use strict';
importScripts('./parser.js');
self.onmessage = ({data})=>{
  try{self.postMessage(LogParser.parse(data.files,data.options))}
  catch(e){self.postMessage({error:e.message})}
};
