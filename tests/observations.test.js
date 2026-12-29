const {test}=require('node:test'),a=require('node:assert/strict');
const R=require('../dist/analysis.js');
function p(number,{seq=1001,ack=9001,len=0,time=number/10,from='client',flags=len?'PSH ACK':'ACK',bytes=[number],window=4096}={}){
 return {number,time,src:from==='client'?'192.0.2.2':'203.0.113.10',dst:from==='client'?'203.0.113.10':'192.0.2.2',protocol:'TCP',bytes:Uint8Array.from(bytes),capt:bytes.length,orig:bytes.length,payload:new Uint8Array(len),details:{'Source port':from==='client'?51514:443,'Destination port':from==='client'?443:51514,SEQ:seq,ACK:ack,Flags:flags,Window:window,'Captured payload':len+' bytes'}};
}
test('51 byte retransmission candidate and reference',()=>{let x=R.observeTcp([p(6,{seq:2740856622,len:51}),p(7,{seq:2740856622,len:51})]);a.equal(x.counts.retransmission,1);a.equal(x.events.get(7).overlap,51);a.equal(x.events.get(7).reference,6)});
test('frame equality within 1ms takes precedence over retransmission',()=>{let x=R.observeTcp([p(1,{len:51,time:1,bytes:[1,2,3]}),p(2,{len:51,time:1.0002,bytes:[1,2,3]})]);a.equal(x.counts.capture,1);a.equal(x.counts.retransmission,0)});
test('identical capture beyond duplicate threshold remains repeat candidate',()=>{let x=R.observeTcp([p(1,{len:51,time:1,bytes:[1,2,3]}),p(2,{len:51,time:1.1,bytes:[1,2,3]})]);a.equal(x.counts.retransmission,1);a.equal(x.counts.capture,0)});
test('out-of-order non-overlapping data is not a retransmission',()=>{let x=R.observeTcp([p(1,{seq:1051,len:50}),p(2,{seq:1001,len:50})]);a.equal(x.events.size,0)});
test('partial overlap is counted once',()=>{let x=R.observeTcp([p(1,{seq:1001,len:50}),p(2,{seq:1051,len:50}),p(3,{seq:1026,len:100})]);a.equal(x.events.get(3).overlap,75)});
test('independent directions do not overlap',()=>{let x=R.observeTcp([p(1,{len:51}),p(2,{len:51,from:'server'})]);a.equal(x.events.size,0)});
test('duplicate ACK and window updates',()=>{let x=R.observeTcp([p(1),p(2),p(3,{window:2048}),p(4,{ack:9002,window:2048})]);a.equal(x.counts.ack,1);a.equal(x.events.get(2).reference,1)});
test('SYN repeat is identified without payload',()=>{let x=R.observeTcp([p(1,{flags:'SYN'}),p(2,{flags:'SYN'})]);a.equal(x.counts.retransmission,1)});
test('sequence wrap across zero',()=>{let x=R.observeTcp([p(1,{seq:4294967290,len:10}),p(2,{seq:0,len:10})]);a.equal(x.events.get(2).overlap,4)});
test('new interval retains originating reference',()=>{let x=R.observeTcp([p(1,{seq:1000,len:10}),p(2,{seq:1010,len:10}),p(3,{seq:1015,len:3})]);a.equal(x.events.get(3).reference,2)});
