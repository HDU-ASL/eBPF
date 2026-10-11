import type {EventV1} from './types/event';
export type Event = EventV1;
export type Row = Record<string, any>;
export async function api(path:string,method='GET',body?:unknown,headers:Record<string,string>={}):Promise<any>{
 const response=await fetch('/api/v1'+path,{method,credentials:'same-origin',headers:{'Content-Type':'application/json',...headers},body:body===undefined?undefined:JSON.stringify(body)});
 const data=await response.json();
 if(!response.ok)throw new Error(`${response.status} ${data.error?.message||'请求失败'} · ${data.error?.request_id||''}`);
 return data;
}
