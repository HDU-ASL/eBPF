<script setup lang="ts">
import {computed,nextTick,onBeforeUnmount,onMounted,reactive,ref,watch} from 'vue';
import type {Terminal} from '@xterm/xterm';
import type {FitAddon} from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import type {Row} from './api';
import UiIcon from './UiIcon.vue';

const props=defineProps<{host?:Row|null}>();
const emit=defineEmits<{close:[];connected:[hostId:string];disconnected:[];credentialsChanged:[]}>();
const form=reactive({name:String(props.host?.name||''),address:String(props.host?.ssh?.address||''),port:Number(props.host?.ssh?.port||22),username:String(props.host?.ssh?.username||''),password:''});
const savedProfile=Boolean(props.host?.ssh);
const credentialSaved=ref(props.host?.ssh?.credential_saved===true),updatingPassword=ref(false),remember=ref(true),credentialNote=ref('');
const useSavedCredential=computed(()=>credentialSaved.value&&!updatingPassword.value);
const fingerprint=ref(String(props.host?.ssh?.fingerprint||'')),keyType=ref(''),trusted=ref(savedProfile);
const stage=ref<'form'|'terminal'>('form'),working=ref(false),problem=ref(''),terminalState=ref('正在连接终端…');
const dialog=ref<HTMLElement>(),terminalEl=ref<HTMLElement>(),closeButton=ref<HTMLButtonElement>();
const connected=ref(false);
const title=computed(()=>stage.value==='terminal'?form.name||'SSH 终端':props.host?'连接主机':'添加 SSH 主机');
const validForm=computed(()=>Boolean(form.name.trim()&&form.address.trim()&&form.username.trim()&&(useSavedCredential.value||form.password)&&Number.isInteger(Number(form.port))&&form.port>=1&&form.port<=65535));
let alive=true,requestGeneration=0,sessionId='',socket:WebSocket|undefined,terminal:Terminal|undefined,fit:FitAddon|undefined,observer:ResizeObserver|undefined;
let returnFocus:HTMLElement|null=null,previousOverflow='',queuedOutput=0;
const messages:Record<string,string>={
 ssh_auth_failed:'认证失败，请检查用户名和密码。',ssh_host_key_changed:'SSH 主机指纹与已确认的记录不同，连接已停止。请核对目标主机。',
 ssh_connect_failed:'无法连接 SSH，请检查地址、端口和目标 SSH 服务。',ssh_timeout:'连接超时，请检查目标主机和网络。',
 ssh_address_invalid:'请输入有效的主机地址。',ssh_address_denied:'该目标地址不能用于远程 SSH 接入，请填写实际主机的局域网地址。',
 ssh_port_invalid:'端口应为 1–65535 的整数。',ssh_parameters_invalid:'请检查主机名称、地址、端口和登录信息。',
 ssh_session_not_found:'SSH 会话已结束，请重新连接。',ssh_session_in_use:'此终端会话已打开，请关闭后重新连接。',
 ssh_connection_limit:'当前 SSH 会话数量已达上限，请先关闭不用的终端。',ssh_busy:'正在建立其他 SSH 连接，请稍后再试。',
 ssh_session_expired:'SSH 会话已超时，请重新连接。',ssh_auth_revoked:'账号权限或登录状态已变化，SSH 会话已关闭。',
 ssh_disconnected:'远端已断开 SSH 连接。',ssh_protocol_invalid:'终端连接数据异常，连接已关闭。',ssh_input_rate_exceeded:'输入过于频繁，连接已关闭。',
 ssh_profile_conflict:'该主机已有不同的 SSH 配置，请核对已保存的连接信息。',host_not_found:'未找到这条主机记录，请刷新列表。',
 ssh_name_invalid:'请输入有效的主机名称。',unauthorized:'登录已失效，请重新登录。',forbidden:'此功能需要管理员权限。',
 ssh_vault_unavailable:'暂时无法使用加密保存的凭据。可输入密码并取消保存，先连接本次。',
 ssh_saved_credential_invalid:'已保存的登录凭据无法读取，请输入密码更新后重试。',
 ssh_saved_credential_missing:'已保存的登录凭据已被移除，请重新输入密码连接。',
 ssh_saved_auth_failed:'已保存的登录凭据认证失败，请更新密码后重试。'
};
function friendly(code:string){return messages[code]||'SSH 操作未完成，请检查连接信息后重试。';}
class SshRequestError extends Error{constructor(readonly code:string){super(friendly(code));}}
async function request(path:string,body?:unknown,method='POST'){
 const response=await fetch('/api/v1'+path,{method,credentials:'same-origin',headers:{'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});
 const data=await response.json();
 if(!response.ok)throw new SshRequestError(String(data.error?.code||''));
 return data;
}
function updatePassword(){
 if(working.value)return;
 requestGeneration++;updatingPassword.value=true;remember.value=true;form.password='';problem.value='';credentialNote.value='';
 nextTick(()=>dialog.value?.querySelector<HTMLInputElement>('[aria-label="SSH密码"]')?.focus());
}
function cancelPasswordUpdate(){
 if(working.value)return;
 requestGeneration++;updatingPassword.value=false;form.password='';problem.value='';credentialNote.value='';
}
async function forgetCredential(){
 if(working.value||!props.host)return;
 const generation=++requestGeneration;working.value=true;problem.value='';form.password='';
 try{
  await request('/admin/ssh/hosts/'+encodeURIComponent(props.host.id)+'/credential',undefined,'DELETE');
  if(!alive||generation!==requestGeneration)return;
  credentialSaved.value=false;updatingPassword.value=false;remember.value=true;credentialNote.value='已忘记保存的登录凭据。下次连接需要输入密码。';emit('credentialsChanged');
  nextTick(()=>dialog.value?.querySelector<HTMLInputElement>('[aria-label="SSH密码"]')?.focus());
 }catch(e){if(alive&&generation===requestGeneration)problem.value=e instanceof Error?e.message:'未能忘记凭据，请重试。';}
 finally{if(alive&&generation===requestGeneration)working.value=false;}
}
function release(id:string):Promise<void>{
 if(!id)return Promise.resolve();
 return fetch('/api/v1/admin/ssh/sessions/'+encodeURIComponent(id),{method:'DELETE',credentials:'same-origin',keepalive:true,signal:AbortSignal.timeout(3000)}).then(()=>{}).catch(()=>{});
}
function teardown(){
 connected.value=false;
 const oldSocket=socket;socket=undefined;
 if(oldSocket){oldSocket.onopen=null;oldSocket.onmessage=null;oldSocket.onerror=null;oldSocket.onclose=null;oldSocket.close();}
 observer?.disconnect();observer=undefined;
 terminal?.dispose();terminal=undefined;fit=undefined;
 const oldSession=sessionId;sessionId='';return release(oldSession);
}
async function close(){form.password='';requestGeneration++;await teardown();if(alive)emit('close');}
function finish(reason:string){
 if(!alive)return;
 connected.value=false;terminalState.value=friendly(reason);if(terminal)terminal.options.disableStdin=true;
 const oldSocket=socket;socket=undefined;if(oldSocket){oldSocket.onmessage=null;oldSocket.onerror=null;oldSocket.onclose=null;oldSocket.close();}
 const oldSession=sessionId;sessionId='';void release(oldSession).then(()=>{if(alive)emit('disconnected');});
}
function send(frame:unknown){
 if(socket?.readyState!==WebSocket.OPEN)return;
 if(socket.bufferedAmount>65536){finish('ssh_input_rate_exceeded');return;}
 socket.send(JSON.stringify(frame));
}
async function startTerminal(generation:number){
 stage.value='terminal';await nextTick();
 const [{Terminal:TerminalConstructor},{FitAddon:FitConstructor}]=await Promise.all([import('@xterm/xterm'),import('@xterm/addon-fit')]);
 if(!alive||generation!==requestGeneration||!terminalEl.value)return;
 terminal=new TerminalConstructor({cursorBlink:true,fontFamily:'Consolas, "Liberation Mono", monospace',fontSize:13,lineHeight:1.25,scrollback:1500,convertEol:false,disableStdin:true,allowProposedApi:false,theme:{background:'#202C30',foreground:'#E6ECE8',cursor:'#C6D9D0',selectionBackground:'#57778080',black:'#273438',red:'#DB9D94',green:'#ABCAA7',yellow:'#D8C499',blue:'#9FBBD0',magenta:'#C5AED1',cyan:'#9FCAC5',white:'#E6ECE8'}});
 fit=new FitConstructor();terminal.loadAddon(fit);terminal.open(terminalEl.value);fit.fit();
 terminal.attachCustomKeyEventHandler(event=>{
  if(event.type==='keydown'&&event.key==='Tab'&&event.shiftKey){event.preventDefault();closeButton.value?.focus();return false;}
  if(event.ctrlKey&&event.shiftKey&&event.key.toLowerCase()==='x')return false;
  return true;
 });
 terminal.onData(data=>{
  if(!connected.value)return;
  if(data.length>16384){problem.value='单次输入过长，已取消发送。请分段输入。';return;}
  // A chunk remains below the server's UTF-8 frame bound even for CJK input.
  const characters=Array.from(data);
  for(let offset=0;offset<characters.length;offset+=2048)send({type:'input',data:characters.slice(offset,offset+2048).join('')});
 });
 terminal.onResize(size=>send({type:'resize',cols:Math.min(300,Math.max(20,size.cols)),rows:Math.min(100,Math.max(5,size.rows))}));
 observer=new ResizeObserver(()=>{if(terminal&&fit&&terminalEl.value?.clientWidth)fit.fit();});observer.observe(terminalEl.value);
 const scheme=location.protocol==='https:'?'wss:':'ws:';
 socket=new WebSocket(scheme+'//'+location.host+'/api/v1/admin/ssh/sessions/'+encodeURIComponent(sessionId)+'/terminal');
 const thisSocket=socket;
 socket.onopen=()=>{
  if(!alive||generation!==requestGeneration||socket!==thisSocket){thisSocket.close();return;}
  connected.value=true;terminalState.value='SSH 已连接';terminal!.options.disableStdin=false;
  fit?.fit();send({type:'resize',cols:Math.min(300,Math.max(20,terminal!.cols)),rows:Math.min(100,Math.max(5,terminal!.rows))});terminal?.focus();
 };
 socket.onmessage=event=>{
  if(!alive||generation!==requestGeneration||socket!==thisSocket)return;
  try{
   if(typeof event.data!=='string'||event.data.length>65536)throw new Error('frame');
   const frame=JSON.parse(event.data);
   if(frame.type==='closed'){finish(String(frame.reason));return;}
   if(frame.type!=='output'||typeof frame.data!=='string')throw new Error('frame');
   queuedOutput+=frame.data.length*4;
   if(queuedOutput>1048576){finish('ssh_disconnected');return;}
   const outputSize=frame.data.length*4;terminal?.write(frame.data,()=>{queuedOutput=Math.max(0,queuedOutput-outputSize);});
  }catch{finish('ssh_protocol_invalid');}
 };
 socket.onerror=()=>{if(socket===thisSocket)finish('ssh_connect_failed');};
 socket.onclose=()=>{if(socket===thisSocket)finish('ssh_disconnected');};
}
async function submit(){
 if(!validForm.value||working.value)return;
 const generation=++requestGeneration;working.value=true;problem.value='';
 try{
  if(!fingerprint.value){
   const result=await request('/admin/ssh/host-key',{address:form.address.trim(),port:Number(form.port)});
   if(!alive||generation!==requestGeneration)return;
   fingerprint.value=result.fingerprint;keyType.value=result.key_type;trusted.value=false;
  }else{
   if(!trusted.value)return;
   const usingSaved=useSavedCredential.value,saveRequested=!usingSaved&&remember.value;
   const body:Record<string,unknown>={name:form.name.trim(),address:form.address.trim(),port:Number(form.port),username:form.username.trim(),fingerprint:fingerprint.value,...(props.host?{host_id:props.host.id}:{}),...(usingSaved?{use_saved_credential:true}:{password:form.password,remember:remember.value})};
   const pending=request('/admin/ssh/connections',body);form.password='';if('password' in body)body.password='';
   const result=await pending;
   if(!alive||generation!==requestGeneration){release(result.session_id);return;}
   credentialSaved.value=result.credential_saved===true;
   credentialNote.value=usingSaved?'已使用保存的登录凭据连接。':saveRequested?(credentialSaved.value?'登录凭据已加密保存，下次可直接连接。':'本次连接未保存登录凭据，下次仍需输入密码。'):(credentialSaved.value?'本次使用输入的密码连接，未更新已保存的凭据。':'本次密码未保存，下次连接需要重新输入。');
   sessionId=result.session_id;emit('connected',result.host_id);await startTerminal(generation);
  }
 }catch(e){
  if(alive&&generation===requestGeneration){
   problem.value=e instanceof Error?e.message:'连接未完成，请重试。';
   if(e instanceof SshRequestError&&['ssh_saved_credential_missing','ssh_saved_credential_invalid','ssh_saved_auth_failed','ssh_vault_unavailable'].includes(e.code)){
    if(e.code==='ssh_saved_credential_missing'){credentialSaved.value=false;emit('credentialsChanged');}
    updatingPassword.value=credentialSaved.value;remember.value=true;form.password='';
    nextTick(()=>dialog.value?.querySelector<HTMLInputElement>('[aria-label="SSH密码"]')?.focus());
   }
   if(stage.value==='terminal'){teardown();terminalState.value='终端未能打开，请关闭后重试。';}
  }
 }finally{if(alive&&generation===requestGeneration)working.value=false;}
}
watch(()=>[form.address,form.port,form.username],()=>{if(!savedProfile){requestGeneration++;working.value=false;fingerprint.value='';keyType.value='';trusted.value=false;problem.value='';}});
function keydown(event:KeyboardEvent){
 if(event.ctrlKey&&event.shiftKey&&event.key.toLowerCase()==='x'){event.preventDefault();close();return;}
 const inTerminal=stage.value==='terminal'&&terminalEl.value?.contains(document.activeElement);
 if(event.key==='Escape'&&!inTerminal){event.preventDefault();event.stopPropagation();close();return;}
 if(event.key!=='Tab'||inTerminal)return;
 const controls=Array.from(dialog.value?.querySelectorAll<HTMLElement>('button:not(:disabled),input:not(:disabled),[tabindex="0"]')||[]).filter(el=>el.getClientRects().length);
 const first=controls[0]||dialog.value,last=controls.at(-1)||dialog.value;
 if(event.shiftKey&&(document.activeElement===first||!dialog.value?.contains(document.activeElement))){event.preventDefault();last?.focus();}
 else if(!event.shiftKey&&(document.activeElement===last||!dialog.value?.contains(document.activeElement))){event.preventDefault();first?.focus();}
}
onMounted(()=>{
 returnFocus=document.activeElement instanceof HTMLElement?document.activeElement:null;previousOverflow=document.body.style.overflow;document.body.style.overflow='hidden';
 document.addEventListener('keydown',keydown,true);nextTick(()=>{if(useSavedCredential.value)dialog.value?.querySelector<HTMLButtonElement>('[type="submit"]')?.focus();else dialog.value?.querySelector<HTMLInputElement>('input:not([readonly])')?.focus();});
});
onBeforeUnmount(()=>{
 alive=false;requestGeneration++;form.password='';teardown();document.removeEventListener('keydown',keydown,true);document.body.style.overflow=previousOverflow;
 const target=returnFocus;nextTick(()=>{if(target?.isConnected)target.focus();});
});
</script>

<template>
 <Teleport to="body">
  <div class="modal-backdrop ssh-backdrop" @click.self="close">
   <section ref="dialog" class="modal ssh-dialog" :class="{'ssh-terminal-dialog':stage==='terminal'}" role="dialog" aria-modal="true" aria-labelledby="ssh-dialog-title" tabindex="-1">
    <header class="dialog-header"><div><div class="section-kicker">{{stage==='terminal'?'远程终端':'SSH 连接'}}</div><h2 id="ssh-dialog-title">{{title}}</h2></div><button ref="closeButton" type="button" class="secondary" @click="close"><UiIcon name="close"/>{{stage==='terminal'?'断开并关闭':'关闭'}}</button></header>
    <p v-if="problem" class="error" role="alert">{{problem}}</p>
    <form v-if="stage==='form'" class="ssh-form" autocomplete="off" @submit.prevent="submit">
     <p class="ssh-intro">填写主机的 SSH 信息，连接后可直接打开终端。登录凭据可加密保存，之后无需重复输入密码。</p>
     <div v-if="props.host" class="ssh-associated">连接将关联现有主机 <strong>{{props.host.name}}</strong></div>
     <div class="ssh-fields">
      <label class="ssh-wide">主机名称<input v-model="form.name" placeholder="如 ubuntu-lab" maxlength="120" :readonly="Boolean(props.host)" :disabled="working" required aria-label="SSH主机名称"></label>
      <label class="ssh-address-field">主机地址<input v-model="form.address" placeholder="如 192.168.5.23" maxlength="253" :readonly="savedProfile" :disabled="working" autocapitalize="off" spellcheck="false" required aria-label="SSH主机地址"></label>
      <label>SSH 端口<input v-model.number="form.port" type="number" min="1" max="65535" :readonly="savedProfile" :disabled="working" required aria-label="SSH端口"></label>
      <label>登录用户名<input v-model="form.username" placeholder="如 leaf" maxlength="120" :readonly="savedProfile" :disabled="working" autocapitalize="off" spellcheck="false" required aria-label="SSH用户名"></label>
      <label v-if="!useSavedCredential">{{credentialSaved?'新的登录密码':'登录密码'}}<input v-model="form.password" type="password" autocomplete="new-password" :disabled="working" maxlength="4096" required aria-label="SSH密码"></label>
     </div>
     <div v-if="credentialSaved" class="ssh-saved-credential"><div><strong>{{updatingPassword?'更新登录密码':'已保存登录凭据'}}</strong><p>{{updatingPassword?'输入新密码并连接，成功保存后才会替换原凭据。':'此管理员账号下可直接连接，无需再次输入密码。'}}</p><small>忘记凭据会断开此账号连接该主机的终端。</small></div><div class="ssh-credential-actions"><button v-if="!updatingPassword" type="button" class="text" :disabled="working" @click="updatePassword">更新密码</button><button v-else type="button" class="text" :disabled="working" @click="cancelPasswordUpdate">取消更新</button><button type="button" class="text" :disabled="working" @click="forgetCredential">忘记凭据</button></div></div>
     <div v-if="!useSavedCredential" class="ssh-remember"><label><input v-model="remember" type="checkbox" :disabled="working" aria-label="加密保存SSH登录凭据"><span>加密保存，之后直接连接</span></label><p>{{remember?'仅供当前管理员使用，可随时更新或忘记。':'不保存本次输入的密码，仅用于这次连接。'}}</p></div>
     <p v-if="credentialNote" class="ssh-credential-note" role="status">{{credentialNote}}</p>
     <div v-if="fingerprint" class="ssh-fingerprint" aria-live="polite"><strong>{{savedProfile?'已保存的主机指纹':'首次连接，请核对主机指纹'}}</strong><small v-if="keyType">{{keyType}}</small><code>{{fingerprint}}</code><label v-if="!savedProfile" class="ssh-trust"><input v-model="trusted" type="checkbox" :disabled="working">确认这是我要连接的主机</label><p v-else class="muted">连接时会校验指纹，主机身份变化将停止连接。</p></div>
     <div class="ssh-form-actions"><span class="muted">SSH 登录和 Agent 采集分别显示。</span><button type="submit" :disabled="working||!validForm||(Boolean(fingerprint)&&!trusted)"><UiIcon :name="working?'refresh':'link'"/>{{working?'正在连接…':fingerprint?(useSavedCredential?'直接连接并打开终端':'连接并打开终端'):'下一步：核对主机'}}</button></div>
    </form>
    <template v-else>
     <div class="ssh-terminal-bar"><span class="status-pill" :class="connected?'tone-success':'tone-neutral'"><span v-if="connected" class="status-dot"></span>{{terminalState}}</span><span class="mono">{{form.username}}@{{form.address}}:{{form.port}}</span></div>
     <p v-if="credentialNote" class="ssh-credential-note" role="status">{{credentialNote}}</p>
     <div ref="terminalEl" class="ssh-terminal" aria-label="SSH交互终端"></div>
     <p class="ssh-terminal-note">在此输入的命令会在远端执行。Shift + Tab 移到关闭按钮，Ctrl + Shift + X 断开连接。</p>
    </template>
   </section>
  </div>
 </Teleport>
</template>
