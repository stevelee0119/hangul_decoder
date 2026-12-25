// Node worker_threads 버전 — 브라우저 워커와 동일한 선별+확정 알고리즘(메시지 배관만 다름)
"use strict";
const { parentPort, workerData } = require("worker_threads");
const pako = require("pako");
const e = new WebAssembly.Instance(new WebAssembly.Module(workerData.wasmBuf)).exports;
const base = (((e.__heap_base ? e.__heap_base.value : 1024)) + 15) & ~15;
const CT = new Uint8Array(workerData.ct), CTFULL = new Uint8Array(workerData.ctfull), ISDOC = workerData.isDoc;

function enc(pw){let ok=true,a=[];for(let i=0;i<pw.length;i++){let c=pw.codePointAt(i);if(c>0xffff)i++;if(c>255){ok=false;break;}a.push(c);}return ok?Uint8Array.from(a):Buffer.from(pw,"utf8");}
function partialInflate(data){const inf=new pako.Inflate({raw:true});const ch=[];inf.onData=(c)=>ch.push(c);try{inf.push(data,2);}catch(_){}let n=0;for(const c of ch)n+=c.length;const o=new Uint8Array(n);let p=0;for(const c of ch){o.set(c,p);p+=c.length;}return o;}
function headOk(inf){if(inf.length<4)return false;const h=(inf[0]|(inf[1]<<8)|(inf[2]<<16)|(inf[3]<<24))>>>0;return (h&0x3ff)===0x10&&((h>>>10)&0x3ff)===0;}
function recordsOk(inf,ft){const n=inf.length;if(n<4)return false;const h0=(inf[0]|(inf[1]<<8)|(inf[2]<<16)|(inf[3]<<24))>>>0;if(ft!=null&&((h0&0x3ff)!==ft||((h0>>>10)&0x3ff)!==0))return false;let pos=0,cnt=0;while(pos+4<=n){const h=(inf[pos]|(inf[pos+1]<<8)|(inf[pos+2]<<16)|(inf[pos+3]<<24))>>>0;let sz=(h>>>20)&0xfff;pos+=4;if(sz===0xfff){if(pos+4>n)return false;sz=(inf[pos]|(inf[pos+1]<<8)|(inf[pos+2]<<16)|(inf[pos+3]<<24))>>>0;pos+=4;}pos+=sz;cnt++;if(cnt>20000)return false;}return cnt>=2&&pos===n;}

function scanConfirm(passwords){
  const n=passwords.length, ctLen=CT.length;
  const encd=new Array(n); let total=0;
  for(let i=0;i<n;i++){encd[i]=enc(passwords[i]);total+=encd[i].length;}
  const pwPtr=base, offPtr=(pwPtr+total+15)&~15, ctPtr=(offPtr+(n+1)*4+15)&~15,
        decPtr=(ctPtr+ctLen+15)&~15, flPtr=(decPtr+n*ctLen+15)&~15, scratch=(flPtr+n+15)&~15,
        end=scratch+128+CTFULL.length*2+64;
  const cur=e.memory.buffer.byteLength; if(cur<end)e.memory.grow(Math.ceil((end-cur)/65536));
  let mem=new Uint8Array(e.memory.buffer); let p=pwPtr; for(let i=0;i<n;i++){mem.set(encd[i],p);p+=encd[i].length;}
  const off=new Int32Array(e.memory.buffer,offPtr,n+1); let acc=0; for(let i=0;i<n;i++){off[i]=acc;acc+=encd[i].length;} off[n]=acc;
  mem.set(CT,ctPtr);
  e.scan(pwPtr,offPtr,n,ctPtr,ctLen,decPtr,flPtr);
  mem=new Uint8Array(e.memory.buffer);
  const flags=mem.subarray(flPtr,flPtr+n);
  for(let i=0;i<n;i++){
    if(!flags[i])continue;
    const dec=mem.subarray(decPtr+i*ctLen,decPtr+i*ctLen+ctLen);
    if(ISDOC&&!headOk(partialInflate(dec)))continue;
    const pb=encd[i], pbP=scratch; mem.set(pb,pbP);
    const ctfP=(pbP+pb.length+15)&~15; mem.set(CTFULL,ctfP);
    const outP=(ctfP+CTFULL.length+15)&~15;
    e.decrypt1(pbP,pb.length,ctfP,CTFULL.length,outP);
    const full=mem.subarray(outP,outP+CTFULL.length);
    if(recordsOk(partialInflate(full),ISDOC?0x10:null))return passwords[i];
  }
  return null;
}
parentPort.on("message",(m)=>{const found=scanConfirm(m.batch);parentPort.postMessage({id:m.id,found,count:m.batch.length});});
