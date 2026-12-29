(function(root){
'use strict';
const parser=typeof require==='function'&&typeof module!=='undefined'?require('./parser.js'):root.PacketLab;
const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
const num=(b,i)=>b[i]*256+b[i+1];
const suiteNames={4865:'TLS_AES_128_GCM_SHA256',4866:'TLS_AES_256_GCM_SHA384',4867:'TLS_CHACHA20_POLY1305_SHA256',4868:'TLS_AES_128_CCM_SHA256',4869:'TLS_AES_128_CCM_8_SHA256'};
const groups={29:'X25519',23:'secp256r1',24:'secp384r1',30:'X448',4588:'X25519MLKEM768'};
const suite=n=>suiteNames[n]||'0x'+n.toString(16).padStart(4,'0');
const group=n=>groups[n]||'0x'+n.toString(16).padStart(4,'0');
const version=n=>({769:'TLS 1.0',770:'TLS 1.1',771:'TLS 1.2',772:'TLS 1.3'})[n]||'0x'+n.toString(16);
function parseCapture(buf){if(buf.byteLength>=4&&new DataView(buf).getUint32(0)===0x0a0d0d0a)return parseNg(buf);return {...parser.parsePcap(buf),format:'PCAP',warnings:[]}}
function parseNg(buf){
 const v=new DataView(buf),bytes=new Uint8Array(buf),packets=[],warnings=new Set();let o=0,le=true,ifs=[],section=-1,truncated=false;
 while(o<buf.byteLength){
  if(packets.length>=10000){truncated=true;break}
  if(o+12>buf.byteLength)throw Error('PCAPNG: 不完全なブロック');
  const sh=v.getUint32(o)===0x0a0d0d0a;
  if(sh){if(o+28>buf.byteLength)throw Error('PCAPNG: 不完全なセクション');let m=v.getUint32(o+8);if(m===0x1a2b3c4d)le=false;else if(m===0x4d3c2b1a)le=true;else throw Error('PCAPNG: 不正なバイト順');ifs=[];section++}
  if(section<0)throw Error('PCAPNG: セクションなし');
  const u16=i=>v.getUint16(i,le),u32=i=>v.getUint32(i,le),kind=u32(o),len=u32(o+4),end=o+len;
  if(len<12||len%4||end>buf.byteLength||u32(end-4)!==len)throw Error('PCAPNG: 不正なブロック長');
  if(sh){if(len<28||u16(o+12)!==1)throw Error('PCAPNG: 未対応セクション')}
  else if(kind===1){if(len<20)throw Error('PCAPNG: 不完全なインターフェース');let a={link:u16(o+8),snap:u32(o+12),resolution:1e-6,offset:0};for(let i=o+16;i+4<=end-4;){let code=u16(i),n=u16(i+2);if(!code)break;let start=i+4,padded=(n+3)&~3;if(start+padded>end-4)throw Error('PCAPNG: 不正なオプション');if(code===9&&n===1){let x=bytes[start];a.resolution=x&128?2**-(x&127):10**-x;}if(code===14&&n===8)a.offset=Number(v.getBigInt64(start,le));i=start+padded;}ifs.push(a)}
  else if(kind===6||kind===2||kind===3){
   let iface,cap,orig,start,time=null;
   if(kind===3){if(len<16)throw Error('PCAPNG: 不完全なSimple Packet');iface=ifs[0];orig=u32(o+8);cap=Math.min(orig,iface?.snap||orig);start=o+12;warnings.add('Simple Packetにはタイムスタンプがありません。')}
   else{if(len<32)throw Error('PCAPNG: 不完全なPacket Block');iface=ifs[kind===6?u32(o+8):u16(o+8)];cap=u32(o+20);orig=u32(o+24);start=o+28;if(iface)time=(u32(o+12)*4294967296+u32(o+16))*iface.resolution+iface.offset;}
   if(!iface||cap>orig||start+((cap+3)&~3)>end-4||cap>buf.byteLength)throw Error('PCAPNG: 不正なパケット長またはインターフェース');
   if(![1,101,228,229].includes(iface.link))warnings.add('未対応リンク種別 '+iface.link+' はOTHERとして表示。');
   const p=parser.parseFrame(bytes.subarray(start,start+cap),iface.link);packets.push({...p,number:packets.length+1,time,capt:cap,orig,link:iface.link,section});
  }
  o=end;
 }
 return{packets,format:'PCAPNG',link:'multiple',warnings:[...warnings],truncated};
}
function helloBody(b,type){
 let o=0;const take=n=>{if(n<0||o+n>b.length)throw Error('truncated hello');let s=b.subarray(o,o+n);o+=n;return s},u8=()=>take(1)[0],u16=()=>num(take(2),0);
 try{
  let legacy=version(u16()),random=hex(take(32));take(u8());let ciphers=[];
  if(type===1){let cs=take(u16());if(cs.length%2)throw Error();for(let i=0;i<cs.length;i+=2)ciphers.push(suite(num(cs,i)));take(u8());}
  else{ciphers=[suite(u16())];take(1)}
  const info={type:type===1?'Client Hello':'Server Hello',legacy,random,ciphers,versions:[],keys:[],sni:'',extensions:[]};if(o===b.length)return info;
  let ext=take(u16()),i=0;
  while(i<ext.length){if(i+4>ext.length)throw Error();let kind=num(ext,i),n=num(ext,i+2);i+=4;if(i+n>ext.length)throw Error();let d=ext.subarray(i,i+n);i+=n;info.extensions.push(kind);
   if(kind===43){let j=type===1?1:0;for(;j+1<d.length;j+=2)info.versions.push(version(num(d,j)));}
   if(kind===0&&type===1&&d.length>=5){let end=Math.min(d.length,2+num(d,0));for(let j=2;j+3<=end;){let t=d[j],l=num(d,j+1);j+=3;if(j+l>end)break;if(t===0)info.sni=new TextDecoder().decode(d.subarray(j,j+l));j+=l;}}
   if(kind===51){let j=type===1?2:0;if(type===2&&d.length===2){info.keys.push({group:group(num(d,0)),length:0,publicKey:'HelloRetryRequest'});continue}while(j+4<=d.length){let g=num(d,j),l=num(d,j+2);j+=4;if(j+l>d.length)break;info.keys.push({group:group(g),length:l,publicKey:hex(d.subarray(j,j+l))});j+=l;}}
  }
  return info;
 }catch{return null}
}
function scanTls(b){let found=[],off=0,parts=[],total=0;
 // Plaintext handshake records only; do not decrypt or guess encrypted messages.
 while(off+5<=b.length){let t=b[off],major=b[off+1],minor=b[off+2],n=num(b,off+3);if(![20,21,22,23].includes(t)||major!==3||minor>4||n>18432||off+5+n>b.length)break;let body=b.subarray(off+5,off+5+n);off+=5+n;if(t===22){parts.push(body);total+=body.length;}}
 let all=new Uint8Array(total),i=0;for(let p of parts){all.set(p,i);i+=p.length;}for(i=0;i+4<=all.length;){let t=all[i],n=all[i+1]*65536+num(all,i+2);i+=4;if(i+n>all.length)break;if(t===1||t===2){let h=helloBody(all.subarray(i,i+n),t);if(h)found.push(h)}i+=n;}
 return found;
}
const has=(p,f)=>String(p.details.Flags||'').split(' ').includes(f);
const endpoint=(p,from)=>((from?p.src:p.dst).includes(':')?'['+(from?p.src:p.dst)+']':from?p.src:p.dst)+':'+p.details[from?'Source port':'Destination port'];
function prefix(ps){let arr=[],length=0,next=null,first=null,gap=false;for(const p of ps){if(!p.payload?.length)continue;let seq=(p.details.SEQ+(has(p,'SYN')?1:0))>>>0;if(next===null){next=seq;first=p;}let delta=(seq-next)|0;if(delta>0){gap=true;break;}let skip=-delta;if(skip>=p.payload.length)continue;let chunk=p.payload.subarray(skip,skip+Math.min(p.payload.length-skip,131072-length));arr.push(chunk);length+=chunk.length;next=(next+chunk.length)>>>0;if(length>=131072)break;}let b=new Uint8Array(length),i=0;for(let a of arr){b.set(a,i);i+=a.length;}return{b,first,gap}}
// Observation-only heuristics; these are not definitive diagnoses or Wireshark expert flags.
function observeTcp(ps,duplicateWindowMs=1){
 const states=new Map(),recent=new Map(),events=new Map(),counts={capture:0,retransmission:0,ack:0,overlapBytes:0};
 const frameHash=b=>{let h=2166136261;for(let x of b)h=Math.imul(h^x,16777619);return (h>>>0).toString(16)+':'+b.length};
 const equal=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
 const deltaMs=(a,b)=>Number.isFinite(a?.time)&&Number.isFinite(b?.time)&&b.time>=a.time?(b.time-a.time)*1000:null;
 for(const p of ps){
  if(p.protocol!=='TCP')continue;
  const src=endpoint(p,true),d=p.details,len=p.payload?.length||0,s=states.get(src)||{anchor:null,ranges:[],controls:new Map(),lastAck:null};states.set(src,s);
  let kind='normal',reference=null,overlap=0,reason='',delay=null;
  // Prefer exact captured-frame duplication within 1ms; even this could be a genuine repeat.
  if(p.bytes?.length&&Number.isFinite(p.time)){
   const k=src+'|'+frameHash(p.bytes),prev=recent.get(k),dt=deltaMs(prev,p);
   if(prev&&dt!==null&&dt<=duplicateWindowMs&&p.orig===prev.orig&&equal(p.bytes,prev.bytes)){kind='capture';reference=prev.number;delay=dt;reason='同一の取得バイト列を短時間に再観測。キャプチャ重複または実際の反復の可能性。';}
   recent.set(k,p);
  }
  // Use captured payload, not advertised length; signed offsets handle sequence wrap locally.
  if(len>0){const seq=(d.SEQ+(has(p,'SYN')?1:0))>>>0;if(s.anchor===null)s.anchor=seq;
   const start=(seq-s.anchor)|0,end=start+len;let i=0,r=s.ranges;
   while(i<r.length&&r[i].end<=start)i++;
   let j=i,cursor=start,additions=[];
   while(j<r.length&&r[j].start<end){let n=Math.max(0,Math.min(end,r[j].end)-Math.max(start,r[j].start));if(n){overlap+=n;if(reference===null)reference=r[j].ref;}if(cursor<r[j].start)additions.push({start:cursor,end:Math.min(end,r[j].start),ref:p.number});cursor=Math.max(cursor,r[j].end);j++}
   if(kind!=='capture'&&overlap){kind='retransmission';reason=overlap===len?'取得済みSEQ範囲と全て重複。再送または重複キャプチャ候補。':'取得済みSEQ範囲と一部重複。再送・再分割等の候補。';}
   if(cursor<end)additions.push({start:cursor,end,ref:p.number});if(kind!=='capture'&&additions.length)r.splice(i,j-i,...r.slice(i,j).concat(additions).sort((a,b)=>a.start-b.start));
  }
  // Repeated SYN/FIN consumes sequence space even when no data is present.
  if(has(p,'SYN')||has(p,'FIN')){const k=d.SEQ+':'+(has(p,'SYN')?'SYN':'FIN')+':'+(has(p,'ACK')?d.ACK:'-'),prev=s.controls.get(k);
   if(kind==='normal'&&prev){kind='retransmission';reference=prev.number;delay=deltaMs(prev,p);reason='同一SEQの接続制御フラグを再観測。再送候補。';}
   if(kind!=='capture')s.controls.set(k,p);
  }
  const pure=has(p,'ACK')&&!len&&['SYN','FIN','RST','PSH','URG'].every(x=>!has(p,x))&&d['Captured payload']==='0 bytes'&&p.capt===p.orig;
  if(kind!=='capture'){
   const prev=s.lastAck;
   if(kind==='normal'&&pure&&prev&&d.ACK===prev.details.ACK&&d.SEQ===prev.details.SEQ&&d.Window===prev.details.Window){kind='ack';reference=prev.number;delay=deltaMs(prev,p);reason='同じSEQ・ACK・Windowを持つ連続したデータなしACK。重複ACK候補。';}
   s.lastAck=pure?p:null;
  }
  if(kind!=='normal'){if(kind==='capture')counts.capture++;else if(kind==='retransmission'){counts.retransmission++;counts.overlapBytes+=overlap;}else counts.ack++;
   events.set(p.number,{kind,reference,delay,overlap,reason});}
 }
 return {counts,events};
}

function flows(ps){
 let map=new Map(),out=[];
 for(const p of ps){if(p.protocol!=='TCP')continue;let src=endpoint(p,true),dst=endpoint(p,false),key=JSON.stringify([p.section??0,...[src,dst].sort()]),f=map.get(key);if(!f||(has(p,'SYN')&&!has(p,'ACK')&&(!f.syn||p.details.SEQ!==f.syn.details.SEQ||src!==f.client||f.closed))){f={client:src,server:dst,packets:[],syn:null,synAck:null,ack:null,closed:false};map.set(key,f);out.push(f)}f.packets.push(p);
  if(has(p,'SYN')&&!has(p,'ACK')&&!f.syn){f.syn=p;f.client=src;f.server=dst}
  if(f.syn&&!f.synAck&&src===f.server&&has(p,'SYN')&&has(p,'ACK')&&p.details.ACK===((f.syn.details.SEQ+1)>>>0))f.synAck=p;
  if(f.synAck&&!f.ack&&src===f.client&&!has(p,'SYN')&&has(p,'ACK')&&p.details.ACK===((f.synAck.details.SEQ+1)>>>0))f.ack=p;
  if(has(p,'FIN')||has(p,'RST'))f.closed=true;
 }
 const ms=(p,q)=>p?.time!=null&&q?.time!=null&&q.time>=p.time?(q.time-p.time)*1000:null;
 for(let f of out){const c=prefix(f.packets.filter(p=>endpoint(p,true)===f.client)),s=prefix(f.packets.filter(p=>endpoint(p,true)===f.server));f.hellos=[...scanTls(c.b),...scanTls(s.b)];f.rtt=ms(f.syn,f.synAck);f.tcpTime=ms(f.syn,f.ack);f.duration=ms(f.packets[0],f.packets.at(-1));f.helloTime=f.hellos.some(h=>h.type==='Client Hello')&&f.hellos.some(h=>h.type==='Server Hello')?ms(c.first,s.first):null;f.gap=c.gap||s.gap;f.first=f.packets[0].number;f.observations=observeTcp(f.packets)}
 return out;
}
async function exchange(crypto=globalThis.crypto){const subtle=crypto?.subtle;if(!subtle)throw Error('Web Crypto APIが利用できません。HTTPSまたはlocalhostで開いてください。');const a=await subtle.generateKey({name:'X25519'},false,['deriveBits']),b=await subtle.generateKey({name:'X25519'},false,['deriveBits']);const A=new Uint8Array(await subtle.exportKey('raw',a.publicKey)),B=new Uint8Array(await subtle.exportKey('raw',b.publicKey));const secretA=new Uint8Array(await subtle.deriveBits({name:'X25519',public:b.publicKey},a.privateKey,256)),secretB=new Uint8Array(await subtle.deriveBits({name:'X25519',public:a.publicKey},b.privateKey,256));return{A,B,secretA,secretB}}
async function aesDemo(message,secret,crypto=globalThis.crypto){const subtle=crypto?.subtle;if(!subtle)throw Error('Web Crypto APIが利用できません。');const material=await subtle.importKey('raw',secret,'HKDF',false,['deriveKey']);const salt=crypto.getRandomValues(new Uint8Array(48));const key=await subtle.deriveKey({name:'HKDF',hash:'SHA-384',salt,info:new TextEncoder().encode('jun-packet-lab demo AES-256-GCM')},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);const iv=crypto.getRandomValues(new Uint8Array(12)),encrypted=new Uint8Array(await subtle.encrypt({name:'AES-GCM',iv,tagLength:128},key,new TextEncoder().encode(message))),plain=new TextDecoder().decode(await subtle.decrypt({name:'AES-GCM',iv,tagLength:128},key,encrypted));const changed=encrypted.slice();changed[0]^=1;let rejected=false;try{await subtle.decrypt({name:'AES-GCM',iv,tagLength:128},key,changed)}catch{rejected=true}return{salt,iv,ciphertext:encrypted.slice(0,-16),tag:encrypted.slice(-16),plain,rejected}}
root.PacketResearch={parseCapture,parseNg,helloBody,scanTls,flows,observeTcp,exchange,aesDemo,hex};if(typeof module!=='undefined')module.exports=root.PacketResearch;
})(globalThis);
