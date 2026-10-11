import fs from 'node:fs';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
const ajv=new Ajv2020({strict:false,allErrors:true});addFormats(ajv);
const schema=JSON.parse(fs.readFileSync('../contracts/event.v1.schema.json','utf8'));
const validate=ajv.compile(schema);
const cases=JSON.parse(fs.readFileSync('../contracts/samples.json','utf8'));
function semantic(e){
 try {
  for(const k of ['sequence','event_time_mono_ns']) if(BigInt(e[k])>18446744073709551615n)return false;
  if(e.exec_seq!==null && e.image_resolution_status==='image_unknown')return false;
  const r=e.result,o=e.object;
  if(['file.open','file.read','file.write','process.exec_failed','net.connect'].includes(e.event_type)){
   const n=BigInt(r.return_value);
   if(n<0n && (r.errno!==Number(-n)||!['failed','denied','pending'].includes(r.status)))return false;
   if(n>=0n && (r.errno!==null||r.status!=='succeeded'))return false;
   if(r.status==='pending' && (e.event_type!=='net.connect'||r.errno!==115))return false;
   if(['file.read','file.write'].includes(e.event_type) && BigInt(o.bytes_count)!==(n>0n?n:0n))return false;
   if(e.event_type==='file.open' && o.fd!==(n>=0n?Number(n):null))return false;
   if(e.event_type==='process.exec_failed' && n>=0n)return false;
  }
  if(['process.exec','process.exec_failed'].includes(e.event_type) && o.argv.reduce((n,s)=>n+Buffer.byteLength(s)+1,0)!==o.argv_bytes)return false;
  return Buffer.byteLength(JSON.stringify(e))<=16384;
 }catch{return false;}
}
let bad=0;
for(const c of cases){const actual=validate(c.event)&&semantic(c.event);if(actual!==c.valid){bad++;console.error(c.name,validate.errors);}}
if(bad)process.exit(1);console.log(`TypeScript/AJV validated ${cases.length} golden cases; uint64 fields remain strings`);
