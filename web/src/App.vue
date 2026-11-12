<script setup lang="ts">
import {ref,computed,onMounted,onBeforeUnmount,nextTick,watch} from 'vue';
import type cytoscape from 'cytoscape';
import type {EChartsType} from 'echarts/core';
import {api,type Row} from './api';
import UiIcon from './UiIcon.vue';
import SshConnect from './SshConnect.vue';
import EventPager from './EventPager.vue';
import {navIcons,pageDescriptions,tone,roleLabel,evidenceLabel,severityLabel,conditionLabel,actionLabel,providerLabel} from './presentation';
const actor=ref<Row|null>(null),page=ref('总览'),space=ref('live'),username=ref(''),password=ref('');
const busy=ref(false),error=ref(''),notice=ref(''),items=ref<Row[]>([]),nextCursor=ref<string|null>(null),truncated=ref(false);
const eventPage=ref(1),eventPageSize=ref(20),eventPageCursors=ref<(string|null)[]>([null]);
const selected=ref<Row|null>(null),raw=ref<Row|null>(null),analysis=ref<Row|null>(null),reason=ref(''),reviewState=ref('triaged');
const reviewBaseVersion=ref<number|null>(null),reviewBaseState=ref('triaged');
const reviewDirty=computed(()=>Boolean(reason.value.trim())||reviewState.value!==reviewBaseState.value);
const reviewConflict=computed(()=>Boolean(selected.value&&reviewBaseVersion.value!==null&&selected.value.review_version!==reviewBaseVersion.value));
function acceptReviewVersion(){if(!selected.value)return;reviewBaseVersion.value=selected.value.review_version;reviewBaseState.value=selected.value.status==='new'?'triaged':selected.value.status;reviewState.value=reviewBaseState.value;reason.value='';}
const eventType=ref(''),eventResult=ref(''),hostFilter=ref(''),procFilter=ref(''),objectFilter=ref(''),category=ref(''),state=ref(''),matchState=ref('matched');
const ruleDraft=ref(''),newHostName=ref(''),credential=ref<Row|null>(null),datasets=ref<Row[]>([]),datasetId=ref('');
const sshOpen=ref(false),sshHost=ref<Row|null>(null);
const taskState=ref(''),taskReason=ref('');
const appliedFilters=ref<Record<string,string>>({}),lastUpdated=ref(''),appliedPage=ref(''),appliedSpace=ref('');
let listScroll=0;
const graphNodes=ref<Row[]>([]);
function entityDisplay(id:string){const node=graphNodes.value.find(n=>n.id===id);return node?.exe_path||node?.path_display||node?.entity_uid||shortId(id);}
const graphEdges=ref<Row[]>([]),graphExpanded=ref(false),graphTruncated=ref(false);
const graphEl=ref<HTMLElement>(),chartEl=ref<HTMLElement>();
let graph:cytoscape.Core|undefined,chart:EChartsType|undefined;
let chartObserver:ResizeObserver|undefined,graphObserver:ResizeObserver|undefined;
let modalReturnFocus:HTMLElement|null=null,bodyOverflow='';
let sessionGeneration=0,listGeneration=0,selectionGeneration=0,analysisGeneration=0,rawGeneration=0,graphGeneration=0,credentialGeneration=0;
let navigationGeneration=0,alertOpenGeneration=0,navigationLoad:Promise<void>=Promise.resolve();
const pending=new Map<number,number>();
const tabs=computed(()=>['总览','主机','事件检索','告警中心','规则管理','回放',...(actor.value?.role==='admin'?['检测队列']:[])]);
const categories:Record<string,string>={reverse_shell:'反向 Shell 候选',sensitive_file:'敏感文件访问',download_execute:'疑似下载执行',web_command:'Web 命令执行'};
const statusNames:Record<string,string>={new:'待复核',triaged:'已初审',confirmed:'已确认',false_positive:'误报',archived:'已归档',queued:'排队中',running:'执行中',retry_wait:'等待重试',blocked:'已阻塞',succeeded:'成功',executed:'已执行',failed:'失败',cancelled:'已取消',partial:'部分完成',completed:'已完成',complete:'已完成',refused:'已拒答',pending:'等待结果',denied:'拒绝',matched:'当前匹配',invalidated:'已纠正',not_run:'未运行',pass:'通过',fail:'未通过',online:'在线',offline:'离线',unknown:'未知',stale:'心跳过期',healthy:'正常',degraded:'降级',registered:'已登记',admin:'管理员',analyst:'分析员',viewer:'只读用户'};
function statusLabel(value:unknown){const key=String(value??'');return statusNames[key]||key||'—';}
function shortId(value:unknown){const text=String(value??'');return text.length>22?text.slice(0,10)+'…'+text.slice(-8):text||'—';}
function formatTime(value:unknown){if(!value)return '—';const date=new Date(String(value));return Number.isNaN(date.getTime())?String(value):date.toLocaleString('zh-CN',{hour12:false});}
function filterValues():Record<string,string>{
 if(page.value==='事件检索')return {host_id:hostFilter.value.trim(),proc_uid:procFilter.value.trim(),object_id:objectFilter.value.trim(),event_type:eventType.value.trim(),result:eventResult.value.trim()};
 if(page.value==='告警中心')return {category:category.value,status:state.value,match_status:matchState.value};
 if(page.value==='检测队列')return {status:taskState.value};
 return {};
}
const filtersDirty=computed(()=>appliedPage.value===page.value&&appliedSpace.value===space.value&&JSON.stringify(filterValues())!==JSON.stringify(appliedFilters.value));
async function applyFilters(){await act(()=>load());}
async function resetFilters(){
 if(page.value==='事件检索'){hostFilter.value='';procFilter.value='';objectFilter.value='';eventType.value='';eventResult.value='';}
 if(page.value==='告警中心'){category.value='';state.value='';matchState.value='matched';}
 if(page.value==='检测队列')taskState.value='';
 await applyFilters();
}
async function openAlerts(status='',alertCategory=''){
 category.value=alertCategory;state.value=status;matchState.value='matched';
 if(page.value==='告警中心')await applyFilters();else page.value='告警中心';
}
async function openAlert(id:string){
 const request=++alertOpenGeneration,session=sessionGeneration,dataSpace=space.value;
 if(page.value!=='告警中心'){category.value='';state.value='';matchState.value='matched';page.value='告警中心';}
 await nextTick();const navigation=navigationGeneration;await navigationLoad;
 if(request!==alertOpenGeneration||session!==sessionGeneration||dataSpace!==space.value||page.value!=='告警中心'||navigation!==navigationGeneration)return;
 await detail(id);
}
function editRule(row:Row){clearSelection();selected.value=row;ruleDraft.value=JSON.stringify(row.config,null,2);nextTick(()=>focusSection('rule-editor'));}
function focusSection(id:string){document.getElementById(id)?.scrollIntoView({behavior:'smooth',block:'start'});}
function disposeChart(){chartObserver?.disconnect();chartObserver=undefined;chart?.dispose();chart=undefined;}
function resizeVisuals(){chart?.resize();graph?.resize();}
function stamp(){const session=sessionGeneration,view=page.value,dataSpace=space.value;return ()=>session===sessionGeneration&&view===page.value&&dataSpace===space.value;}
function clearSelection(){selectionGeneration++;analysisGeneration++;rawGeneration++;graphGeneration++;selected.value=null;raw.value=null;analysis.value=null;reviewBaseVersion.value=null;reason.value='';ruleDraft.value='';graphEdges.value=[];graphNodes.value=[];graphTruncated.value=false;graphObserver?.disconnect();graphObserver=undefined;graph?.destroy();graph=undefined;}
function backToList(){alertOpenGeneration++;clearSelection();nextTick(()=>window.scrollTo({top:listScroll,behavior:'instant'}));}
function showRaw(row:Row|null){rawGeneration++;raw.value=row;}
function hideCredential(){credentialGeneration++;credential.value=null;}
function openSSH(row:Row|null=null){hideCredential();sshHost.value=row;sshOpen.value=true;}
function closeSSH(){sshOpen.value=false;sshHost.value=null;if(actor.value&&page.value==='主机')void act(()=>load());}
function refreshHosts(){if(actor.value&&page.value==='主机')void act(()=>load());}
function hasHeartbeat(row:Row){return Boolean(row.health&&Object.keys(row.health).length);}
function agentStatus(row:Row){return hasHeartbeat(row)?(row.status==='collecting'?'采集中':statusLabel(row.status)):'尚未接入 Agent';}
async function act(fn:()=>Promise<void>){
 const generation=sessionGeneration,current=stamp();pending.set(generation,(pending.get(generation)||0)+1);busy.value=true;error.value='';notice.value='';
 try{await fn();}catch(e){if(current())error.value=String(e);}finally{const count=(pending.get(generation)||1)-1;if(count)pending.set(generation,count);else pending.delete(generation);busy.value=(pending.get(sessionGeneration)||0)>0;}
}
async function login(){
 const generation=++sessionGeneration;
 await act(async()=>{await api('/auth/session','POST',{username:username.value,password:password.value});if(generation!==sessionGeneration)return;password.value='';const result=await api('/auth/session');if(generation!==sessionGeneration)return;actor.value=result;await load();});
}
async function logout(){
 sshOpen.value=false;sshHost.value=null;
 sessionGeneration++;listGeneration++;resetEventPages();eventPageSize.value=20;clearSelection();hideCredential();actor.value=null;items.value=[];datasets.value=[];nextCursor.value=null;truncated.value=false;taskReason.value='';reason.value='';ruleDraft.value='';password.value='';error.value='';notice.value='';page.value='总览';space.value='live';matchState.value='matched';
 category.value='';state.value='';hostFilter.value='';procFilter.value='';objectFilter.value='';eventType.value='';eventResult.value='';taskState.value='';newHostName.value='';appliedFilters.value={};appliedPage.value='';appliedSpace.value='';lastUpdated.value='';disposeChart();
 await act(async()=>{await api('/auth/session','DELETE');});
}
function resetEventPages(){eventPage.value=1;eventPageCursors.value=[null];}
async function loadEventPage(target=1,useApplied=false,size=eventPageSize.value,reset=false){
 if(![20,50,100].includes(size))return;
 const cursors=reset?[null]:[...eventPageCursors.value];
 if(!Number.isInteger(target)||target<1||target>cursors.length)return;
 const current=stamp(),generation=++listGeneration;clearSelection();
 const filters=useApplied&&appliedPage.value==='事件检索'&&appliedSpace.value===space.value?{...appliedFilters.value}:filterValues();
 const params=new URLSearchParams({space:space.value,limit:String(size)}),cursor=cursors[target-1];
 if(cursor)params.set('cursor',cursor);
 for(const [key,value] of Object.entries(filters))if(value)params.set(key,value);
 let result:Row;
 try{result=await api('/events?'+params);}
 catch(error){if(!current()||generation!==listGeneration)return;throw error;}
 if(!current()||generation!==listGeneration)return;
 // Commit the page and cursor chain together only after a successful response.
 // A previous-page fetch rebuilds its next cursor instead of trusting old pages.
 const history=cursors.slice(0,target);
 if(result.next_cursor)history.push(result.next_cursor);
 items.value=result.items;nextCursor.value=result.next_cursor;truncated.value=result.truncated;
 eventPage.value=target;eventPageSize.value=size;eventPageCursors.value=history;
 appliedFilters.value=filters;appliedPage.value='事件检索';appliedSpace.value=space.value;lastUpdated.value=new Date().toISOString();
}
async function changeEventPage(target:number){
 if(busy.value||page.value!=='事件检索'||target===eventPage.value)return;
 const current=stamp();await act(()=>loadEventPage(target,true));
 if(current()&&eventPage.value===target){await nextTick();document.getElementById('event-records')?.scrollIntoView({block:'start',behavior:'instant'});}
}
async function changeEventPageSize(size:number){
 if(busy.value||page.value!=='事件检索'||size===eventPageSize.value)return;
 const current=stamp();await act(()=>loadEventPage(1,true,size,true));
 if(current()&&eventPageSize.value===size){await nextTick();document.getElementById('event-records')?.scrollIntoView({block:'start',behavior:'instant'});}
}
async function load(append=false,useApplied=false){
 if(page.value==='事件检索'){await loadEventPage(1,useApplied,eventPageSize.value,true);return;}
 const current=stamp(),generation=++listGeneration;clearSelection();
 const filters=(append||useApplied)&&appliedPage.value===page.value&&appliedSpace.value===space.value?{...appliedFilters.value}:filterValues();
 if(!append){items.value=[];nextCursor.value=null;truncated.value=false;}
 const valid=()=>current()&&generation===listGeneration;
 let url='';const params=new URLSearchParams({limit:'100'});
 if(append&&nextCursor.value)params.set('cursor',nextCursor.value);
 if(page.value==='主机')url='/hosts';
 else if(page.value==='检测队列'){url='/detection-tasks';params.set('space',space.value);}
 else if(page.value==='规则管理')url='/rules';
 else if(page.value==='回放'){const result=await api('/replay-datasets');if(!valid())return;datasets.value=result.items;datasetId.value=datasets.value[0]?.dataset_id||'';items.value=[];return;}
 else {params.set('space',space.value);url=page.value==='事件检索'?'/events':'/alerts';
  if(page.value==='总览')params.set('match_status','matched');
 }
 for(const [key,value] of Object.entries(filters))if(value)params.set(key,value);
 const result=await api(url+'?'+params);if(!valid())return;items.value=append?[...items.value,...result.items]:result.items;nextCursor.value=result.next_cursor;truncated.value=result.truncated;
 appliedFilters.value=filters;appliedPage.value=page.value;appliedSpace.value=space.value;lastUpdated.value=new Date().toISOString();
 if(page.value==='总览'){
  await nextTick();const charts=await import('./charts');if(!valid()||!chartEl.value)return;disposeChart();chart=charts.init(chartEl.value);chartObserver=new ResizeObserver(()=>chart?.resize());chartObserver.observe(chartEl.value);
  chart.setOption({tooltip:{trigger:'axis',axisPointer:{type:'shadow'}},xAxis:{type:'category',data:Object.values(categories),axisLabel:{interval:0,fontSize:11,color:'#655F58'},axisLine:{lineStyle:{color:'#E4D3B8'}},axisTick:{show:false}},yAxis:{type:'value',minInterval:1,axisLabel:{color:'#655F58'},splitLine:{lineStyle:{color:'#EEE0C9'}}},series:[{type:'bar',data:Object.keys(categories).map(k=>items.value.filter(x=>x.category===k).length),itemStyle:{color:'#496F76',borderRadius:[5,5,0,0]},barMaxWidth:40}],grid:{left:40,right:18,top:25,bottom:45}});
 }
}
async function detail(id:string){
 alertOpenGeneration++;
 listScroll=window.scrollY;
 clearSelection();const current=stamp(),generation=selectionGeneration;
 await act(async()=>{const result=await api('/alerts/'+encodeURIComponent(id));if(!current()||generation!==selectionGeneration)return;selected.value=result;graphExpanded.value=false;reviewState.value=result.status==='new'?'triaged':result.status||'triaged';reviewBaseVersion.value=result.review_version;reviewBaseState.value=reviewState.value;reason.value='';await nextTick();window.scrollTo({top:0,behavior:'instant'});await drawGraph();});
}
async function refreshView(){
 if(page.value!=='告警中心'||!selected.value){await act(()=>load(false,true));return;}
 const current=stamp(),generation=++selectionGeneration,id=selected.value.id,analysisId=analysis.value&&analysis.value.alert_id===id?analysis.value.id:null;
 analysisGeneration++;rawGeneration++;graphGeneration++;showRaw(null);
 await act(async()=>{
  const result=await api('/alerts/'+encodeURIComponent(id));if(!current()||generation!==selectionGeneration||selected.value?.id!==id)return;
  selected.value=result;if(analysis.value&&analysis.value.alert_id===id){analysis.value={...analysis.value,current_evidence_version:result.evidence_version,evidence_current:analysis.value.snapshot_evidence_version===result.evidence_version&&result.match_status==='matched'};}items.value=items.value.map(row=>row.id===id?{...row,...result}:row);lastUpdated.value=new Date().toISOString();
  if(!reviewDirty.value){reviewState.value=result.status==='new'?'triaged':result.status||'triaged';reviewBaseVersion.value=result.review_version;reviewBaseState.value=reviewState.value;}
  await nextTick();await drawGraph();
  if(analysisId&&current()&&generation===selectionGeneration&&analysis.value?.id===analysisId){const fence=analysisFence();await fetchAnalysis(analysisId,fence);}
 });
}
async function evidence(id:string){
 const current=stamp(),selection=selectionGeneration,generation=++rawGeneration,dataSpace=space.value;
 await act(async()=>{const result=await api('/events?'+new URLSearchParams({space:dataSpace,event_id:id}));if(current()&&selection===selectionGeneration&&generation===rawGeneration)raw.value=result.items[0]||null;});
}
async function drawGraph(){
 if(!selected.value||!graphEl.value)return;
 const current=stamp(),selection=selectionGeneration,generation=++graphGeneration,alertId=selected.value.id,container=graphEl.value;
 const g=await api('/incidents/'+selected.value.incident_id+'/graph?'+new URLSearchParams({hops:graphExpanded.value?'2':'0',max_nodes:graphExpanded.value?'200':'100'}));
 const cytoscapeModule=await import('cytoscape');
 if(!current()||selection!==selectionGeneration||generation!==graphGeneration||selected.value?.id!==alertId||graphEl.value!==container)return;
 graphTruncated.value=g.truncated;graphEdges.value=g.edges;graphNodes.value=g.items;graphObserver?.disconnect();graph?.destroy();graph=cytoscapeModule.default({container,elements:[...g.items.map((n:Row)=>({data:{id:n.id,label:n.exe_path||n.path_display||n.entity_uid,kind:n.kind}})),...g.edges.map((e:Row)=>({data:{id:e.edge_id,source:e.source,target:e.target,label:e.edge_type,event_ids:e.event_ids}}))],layout:{name:'breadthfirst',directed:true,padding:40},style:[{selector:'node',style:{'background-color':'#496F76','label':'data(label)','color':'#473321','font-size':11,'text-wrap':'wrap','text-max-width':'150px','text-margin-y':8,'text-valign':'bottom','width':32,'height':32}},{selector:'edge',style:{width:2,'line-color':'#A6BEBA','target-arrow-color':'#A6BEBA','target-arrow-shape':'triangle','curve-style':'bezier','label':'data(label)','font-size':10,'color':'#655F58','text-background-color':'#FFFCF6','text-background-opacity':1,'text-background-padding':'3px'}}]});graph.on('tap','edge',(evt)=>evidence(evt.target.data('event_ids')[0]));graphObserver=new ResizeObserver(()=>graph?.resize());graphObserver.observe(container);
}
function analysisFence(){
 const current=stamp(),selection=selectionGeneration,generation=++analysisGeneration,alertId=selected.value?.id;
 return {alertId,valid:()=>current()&&selection===selectionGeneration&&generation===analysisGeneration&&selected.value?.id===alertId};
}
async function fetchAnalysis(id:string,fence:ReturnType<typeof analysisFence>){
 const result=await api('/analyses/'+encodeURIComponent(id));
 if(fence.valid()&&result.alert_id===fence.alertId){
  analysis.value=result;
  if(selected.value){const saved=selected.value.analyses||[],entry={id:result.id,status:result.status};selected.value={...selected.value,analyses:saved.some((row:Row)=>row.id===result.id)?saved.map((row:Row)=>row.id===result.id?{...row,...entry}:row):[entry,...saved]};}
 }
}
async function loadAnalysis(id:string){if(!selected.value)return;const fence=analysisFence();analysis.value=null;await act(()=>fetchAnalysis(id,fence));}
async function startAnalysis(){if(!selected.value||selected.value.match_status==='invalidated')return;const fence=analysisFence();analysis.value=null;await act(async()=>{const result=await api('/alerts/'+fence.alertId+'/analyses','POST',{}, {'Idempotency-Key':crypto.randomUUID()});if(fence.valid())await fetchAnalysis(result.id,fence);});}
async function refreshAnalysis(){if(analysis.value)await loadAnalysis(analysis.value.id);}
async function cancelAnalysis(){if(!analysis.value)return;const id=analysis.value.id,fence=analysisFence();await act(async()=>{await api('/analyses/'+id+'/cancel','POST');if(fence.valid())await fetchAnalysis(id,fence);});}
async function feedback(){
 if(!selected.value)return;const current=stamp(),selection=selectionGeneration,id=selected.value.id,body={status:reviewState.value,reason:reason.value,version:reviewBaseVersion.value};
 await act(async()=>{const result=await api('/alerts/'+id+'/feedback','POST',body);if(current()&&selection===selectionGeneration&&selected.value?.id===id){selected.value={...selected.value,...result};reviewBaseVersion.value=result.review_version;reviewBaseState.value=reviewState.value;items.value=items.value.map(row=>row.id===id?{...row,...result}:row).filter(row=>row.id!==id||!appliedFilters.value.status||row.status===appliedFilters.value.status);reason.value='';notice.value='复核已保存，列表状态已同步';}});
}
async function createRule(){if(!selected.value)return;const current=stamp(),rule=selected.value.rule_id,draft=ruleDraft.value;await act(async()=>{const r=await api('/rules/'+rule+'/versions','POST',JSON.parse(draft));if(!current())return;await load();if(current())notice.value='候选版本已创建：'+r.id;});}
async function replayRule(r:Row){const current=stamp();await act(async()=>{const x=await api('/rule-versions/'+encodeURIComponent(r.id)+'/replays','POST');if(!current())return;await load();if(current())notice.value='回归结果：'+x.status;});}
async function activateRule(r:Row){const current=stamp(),body={reason:reason.value};await act(async()=>{await api('/rule-versions/'+encodeURIComponent(r.id)+'/activate','POST',body);if(!current())return;await load();if(current())notice.value='规则版本已启用';});}
async function replay(){const current=stamp(),dataset=datasetId.value;await act(async()=>{const r=await api('/replay-runs','POST',{dataset_id:dataset});if(!current())return;category.value='';state.value='';matchState.value='matched';space.value=r.space;page.value='告警中心';await nextTick();notice.value='回放已入库，等待独立检测 Worker';});}
async function registerHost(){hideCredential();const current=stamp(),token=credentialGeneration,name=newHostName.value.trim();await act(async()=>{const result=await api('/admin/hosts','POST',{name});if(current()&&token===credentialGeneration){credential.value=result;newHostName.value='';await load();}});}
async function hostCredential(row:Row){
 hideCredential();const current=stamp(),generation=credentialGeneration;
 await act(async()=>{const result=await api('/admin/hosts/'+encodeURIComponent(row.id)+'/credentials','POST',{confirm:true});if(current()&&generation===credentialGeneration){credential.value=result;nextTick(()=>focusSection('host-credential'));}});
}
async function retryTask(row:Row){const current=stamp(),body={reason:taskReason.value};await act(async()=>{await api('/detection-tasks/'+encodeURIComponent(row.id)+'/retry','POST',body);if(!current())return;taskReason.value='';await load();if(current())notice.value='检测任务已重新排队；原始事件与审计记录保留';});}
function exportReport(){if(!selected.value)return;const linked=analysis.value?.alert_id===selected.value.id?analysis.value:null;const url=URL.createObjectURL(new Blob([JSON.stringify({alert:selected.value,analysis:linked},null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download='evidence-report.json';a.click();URL.revokeObjectURL(url);}
function modalKeydown(event:KeyboardEvent){
 if(!raw.value)return;
 if(event.key==='Escape'){event.preventDefault();showRaw(null);return;}
 if(event.key!=='Tab')return;
 const dialog=document.querySelector<HTMLElement>('[role="dialog"]');if(!dialog)return;
 const controls=Array.from(dialog.querySelectorAll<HTMLElement>('button:not(:disabled),a[href],input:not(:disabled),select:not(:disabled),textarea:not(:disabled),[tabindex]:not([tabindex="-1"])')).filter(el=>el.getClientRects().length>0);
 const first=controls[0]||dialog,last=controls.at(-1)||dialog;
 if(event.shiftKey&&(document.activeElement===first||!dialog.contains(document.activeElement))){event.preventDefault();last.focus();}
 else if(!event.shiftKey&&(document.activeElement===last||!dialog.contains(document.activeElement))){event.preventDefault();first.focus();}
}
watch(raw,(value,old)=>{
 if(value&&!old){modalReturnFocus=document.activeElement instanceof HTMLElement?document.activeElement:null;bodyOverflow=document.body.style.overflow;document.body.style.overflow='hidden';nextTick(()=>{const dialog=document.querySelector<HTMLElement>('[role="dialog"]');(dialog?.querySelector<HTMLElement>('button')||dialog)?.focus();});}
 if(!value&&old){document.body.style.overflow=bodyOverflow;const target=modalReturnFocus;modalReturnFocus=null;nextTick(()=>{if(target?.isConnected)target.focus();});}
},{flush:'sync'});
watch([page,space],()=>{sshOpen.value=false;sshHost.value=null;navigationGeneration++;listGeneration++;resetEventPages();items.value=[];nextCursor.value=null;truncated.value=false;clearSelection();hideCredential();disposeChart();taskReason.value='';newHostName.value='';lastUpdated.value='';if(actor.value)navigationLoad=act(()=>load());});
onMounted(async()=>{document.addEventListener('keydown',modalKeydown);window.addEventListener('resize',resizeVisuals);const generation=sessionGeneration;try{const result=await api('/auth/session');if(generation!==sessionGeneration)return;actor.value=result;await act(()=>load());}catch{/* login remains available */}});
onBeforeUnmount(()=>{document.removeEventListener('keydown',modalKeydown);window.removeEventListener('resize',resizeVisuals);clearSelection();disposeChart();});
</script>


<template>
 <div v-if="!actor" class="login">
  <section class="login-story"><span class="login-specimen" aria-hidden="true"></span><div class="login-brand"><UiIcon name="shield"/> HOST EVIDENCE</div><div><div class="section-kicker">Linux 主机安全 · 行为证据</div><h1>让每一次判断，<br>都有迹可循。</h1><p>从分散的主机行为中发现线索，<br>沿证据还原过程，再由你做出判断。</p><div class="login-divider"></div><div class="login-caption"><span>01 / 多源采集</span><span>02 / 证据分析</span><span>03 / 人工复核</span></div></div><small>候选告警需要复核，模型分析始终保留证据出处。</small></section>
  <div class="login-card"><div class="brand-mark"><UiIcon name="shield"/></div><div class="section-kicker">欢迎回来</div><h2>登录主机证据平台</h2><p>进入工作台，查看告警与行为证据。</p><form @submit.prevent="login"><label>用户名<input v-model="username" autocomplete="username" placeholder="输入用户名" required></label><label>密码<input v-model="password" type="password" autocomplete="current-password" placeholder="输入密码" required></label><button :disabled="busy">{{busy?'正在登录…':'登录'}}<UiIcon name="arrow"/></button></form><p v-if="error" class="error" role="alert">{{error}}</p><small>使用已分配的账号登录 · 权限由角色决定</small></div>
 </div>
 <div v-else class="layout">
  <aside class="app-sidebar"><div class="brand"><div class="brand-mark"><UiIcon name="shield"/></div><div>主机证据<span>HOST EVIDENCE</span></div></div><div class="nav-caption">工作空间</div><nav aria-label="主导航"><button v-for="tab in tabs" :key="tab" :class="{active:page===tab}" :aria-current="page===tab?'page':undefined" @click="page=tab"><UiIcon :name="navIcons[tab]"/><span class="nav-label">{{tab}}</span></button></nav><div class="sidebar-footer"><div class="sidebar-user"><span class="avatar">{{actor.username.slice(0,1).toUpperCase()}}</span><div><strong>{{actor.username}}</strong><small>{{roleLabel(actor.role)}}</small></div></div><button @click="logout"><UiIcon name="logout"/>退出登录</button></div></aside>
  <main>
   <header class="workspace-header"><div class="page-heading"><div class="section-kicker">安全工作台 <span>/ {{selected&&page==='告警中心'?'告警中心':page}}</span></div><h1>{{selected&&page==='告警中心'?'告警详情':page}}</h1><p class="page-description">{{pageDescriptions[page]}}</p></div><div class="workspace-tools"><div class="space-control"><span class="badge" :class="{replay:space!=='live'}"><span class="status-dot"></span>{{space==='live'?'实时空间':'隔离回放'}}</span><label>数据空间<input v-model.lazy="space" aria-label="数据空间" title="输入 live 或回放空间标识，离开输入框后切换"></label></div><button class="secondary refresh-button" @click="refreshView" :disabled="busy"><UiIcon name="refresh"/>刷新</button></div></header>
   <div class="status-strip"><span>{{space==='live'?'仅展示当前实时空间的数据':'回放数据与实时空间隔离，来源保持明确'}}</span><span v-if="lastUpdated">更新于 {{formatTime(lastUpdated)}}</span></div>
   <p v-if="error" class="error" role="alert">{{error}}</p><p v-if="notice" class="notice" role="status">{{notice}}</p><div v-if="busy" class="loading" aria-live="polite"><span></span>正在处理，请稍候…</div>

   <section v-if="page==='总览'" class="overview">
    <div class="cards"><article><div class="metric-label">当前页告警<UiIcon name="alert"/></div><div class="metric-value">{{items.length}}<span>条</span></div><div class="metric-foot">仅统计已加载的当前匹配告警<button class="text" @click="openAlerts()">查看全部<UiIcon name="arrow"/></button></div></article><article class="priority-metric"><div class="metric-label">等待复核<UiIcon name="clock"/></div><div class="metric-value">{{items.filter(x=>x.status==='new').length}}<span>条</span></div><div class="metric-foot">从尚未处理的线索开始<button class="text" @click="openAlerts('new')">去复核<UiIcon name="arrow"/></button></div></article><article><div class="metric-label">已作出复核结论<UiIcon name="check"/></div><div class="metric-value">{{items.filter(x=>['confirmed','false_positive','archived'].includes(x.status)).length}}<span>条</span></div><div class="metric-foot">含已确认、误报与已归档<span class="muted">当前页范围</span></div></article></div>
    <div class="overview-grid"><article class="panel"><div class="section-heading"><div><div class="section-kicker">行为分布</div><h2>告警主要来自哪里</h2></div><span class="badge">{{space==='live'?'LIVE':'REPLAY'}}</span></div><div ref="chartEl" class="chart"></div><p class="muted">{{truncated?'仍有更多告警未加载，图表不代表全部数据。':'统计范围为当前加载的数据。'}} 点击下方类别查看对应告警。</p><div class="category-links"><button v-for="(label,key) in categories" :key="key" class="text" @click="openAlerts('',String(key))">{{label}}<UiIcon name="arrow"/></button></div></article>
    <article class="panel activity-panel"><div class="section-heading"><div><div class="section-kicker">继续调查</div><h2>最近返回的告警</h2></div><button class="text" @click="openAlerts()">进入告警中心<UiIcon name="arrow"/></button></div><div v-if="items.length" class="recent-list"><button v-for="row in items.slice(0,5)" :key="row.id" class="recent-row" @click="openAlert(row.id)"><span class="category-mark"><UiIcon name="alert"/></span><span><strong>{{categories[row.category]}}</strong><small>{{evidenceLabel(row.evidence_level)}} · {{shortId(row.subject_ids?.[0]||row.id)}}</small></span><span class="status-pill" :class="tone(row.status)">{{statusLabel(row.status)}}</span><UiIcon name="arrow"/></button></div><div v-else class="empty-state compact" data-testid="overview-empty"><UiIcon name="shield"/><h3>当前空间暂无告警</h3><p>可以检查主机接入状态，或运行隔离回放体验证据复核。</p><div class="action-row"><button class="secondary" @click="page='主机'">查看主机</button><button class="text" @click="page='回放'">选择回放数据</button></div></div></article></div>
    <div class="workflow-note"><UiIcon name="link"/><div><strong>复核从证据开始</strong><p>查看命中条件 → 核对原始事件 → 记录复核结论。模型解释作为辅助依据，候选告警不等于确认攻击。</p></div></div>
   </section>

   <section v-if="page==='事件检索'">
    <form class="filter-panel" @submit.prevent="applyFilters"><div class="filters"><label>主机<input v-model="hostFilter" placeholder="主机 UUID" aria-label="主机过滤"></label><label>进程实例<input v-model="procFilter" placeholder="完整进程身份" aria-label="进程过滤"></label><label>文件 / 连接<input v-model="objectFilter" placeholder="完整对象身份" aria-label="对象过滤"></label><label>事件类型<input v-model="eventType" placeholder="如 file.read" aria-label="事件类型" list="event-types"></label><label>操作结果<input v-model="eventResult" placeholder="如 succeeded" aria-label="操作结果" list="event-results"></label></div><datalist id="event-types"><option value="process.exec"/><option value="file.open"/><option value="file.read"/><option value="file.write"/><option value="net.state"/></datalist><datalist id="event-results"><option value="succeeded"/><option value="failed"/><option value="pending"/></datalist><div class="filter-actions"><span class="filter-note">{{filtersDirty?'筛选条件已修改，点击检索后生效。':'使用完整身份检索，避免将同名对象混为一谈。'}}</span><button type="button" class="text" @click="resetFilters" :disabled="busy">清空筛选</button><button :disabled="busy"><UiIcon name="search"/>检索</button></div></form>
    <div id="event-records" class="table-wrap event-records"><div class="table-toolbar"><h2>事件记录</h2><small class="mobile-scroll-hint">左右滑动查看全部列</small></div><EventPager :page="eventPage" :page-size="eventPageSize" :count="items.length" :known-pages="eventPageCursors.length" :busy="busy" label="事件分页（顶部）" @page="changeEventPage" @size="changeEventPageSize"/><table><thead><tr><th>事件时间</th><th>类型 / 结果</th><th>主体 / 对象</th><th>数据来源</th><th>操作</th></tr></thead><tbody><tr v-for="row in items" :key="row.event_id"><td class="time-cell" :title="row.event_time_wall">{{formatTime(row.event_time_wall)}}<small class="mono" :title="row.event_time_mono_ns+' ns'">{{shortId(row.event_id)}}</small></td><td><strong>{{row.event_type}}</strong><small><span class="status-pill" :class="tone(row.result.status)">{{statusLabel(row.result.status)}}</span> {{row.result.status}}</small></td><td><span class="identity mono" :title="row.proc_uid">{{shortId(row.proc_uid)}}</span><small :title="row.object.path_display||row.object.connection_id||row.object.exe_path">{{row.object.path_display||row.object.exe_path||(row.object.connection_id?shortId(row.object.connection_id):null)||'—'}}</small></td><td>{{row.data_origin}}<small>{{row.source_origin}}<span v-if="row.capture_quality.truncated" class="tone-warning"> · 采集截断</span></small></td><td><button class="text table-action" @click="showRaw(row)">原始事件<UiIcon name="arrow"/></button></td></tr></tbody></table><EventPager :page="eventPage" :page-size="eventPageSize" :count="items.length" :known-pages="eventPageCursors.length" :busy="busy" label="事件分页（底部）" @page="changeEventPage" @size="changeEventPageSize"/></div>
   </section>

   <section v-if="page==='主机'">
    <div v-if="actor.role==='admin'" class="filter-panel host-connect-intro"><div><div class="section-kicker">远程主机</div><h2>添加主机，直接打开终端</h2><p class="muted">通过 SSH 登录目标主机。需要行为监测时，再在目标 Linux 主机配置采集 Agent。</p></div><button @click="openSSH()" :disabled="busy"><UiIcon name="link"/>添加 SSH 主机</button></div>
    <details v-if="actor.role==='admin'" class="panel host-manual"><summary>手动配置 Agent <span class="muted">适用于已准备好采集程序的 Linux 主机</span></summary><p class="muted">Agent 在被监测的 Linux 主机采集行为，并凭专用令牌向本平台上报。下面只创建上报身份，不建立 SSH 连接。</p><form class="host-registration" @submit.prevent="registerHost"><label>主机名称<input v-model="newHostName" placeholder="如 linux-lab-01" aria-label="主机名称" required></label><button :disabled="busy||!newHostName.trim()"><UiIcon name="server"/>创建 Agent 上报身份</button></form></details>
    <div v-if="credential&&actor.role==='admin'" id="host-credential" class="notice"><p>这是 Agent 上报凭据，仅本次显示，请保存到目标主机的受保护配置。它不用于 SSH 登录。</p><pre>{{JSON.stringify(credential,null,2)}}</pre><button @click="hideCredential">已保存并隐藏</button></div>
    <div class="host-grid">
     <article v-for="row in items" :key="row.id" class="panel host-card">
      <div class="section-heading"><span class="category-mark"><UiIcon name="server"/></span><span class="status-pill" :class="hasHeartbeat(row)?tone(row.status):'tone-neutral'">{{agentStatus(row)}}</span></div>
      <h2>{{row.name}}</h2><p class="mono muted host-id" :title="row.id">{{row.id}}</p>
      <div class="host-channel">
       <div><span class="host-channel-title">SSH 远程登录</span><strong v-if="row.ssh" class="mono">{{row.ssh.username}}@{{row.ssh.address}}:{{row.ssh.port}}</strong><span v-else class="muted">尚未配置连接信息</span><small v-if="actor.role==='admin'&&row.ssh?.credential_saved" class="host-saved-hint">已保存登录凭据，下次可直接连接</small></div>
       <span v-if="row.ssh" class="status-pill" :class="row.ssh.connected?'tone-success':'tone-neutral'">{{row.ssh.connected?'终端会话已连接':'未连接'}}</span>
       <button v-if="actor.role==='admin'" class="secondary" @click="openSSH(row)"><UiIcon name="link"/>{{row.ssh?'SSH 连接':'配置 SSH 连接'}}</button>
      </div>
      <div class="host-channel host-agent-channel"><div><span class="host-channel-title">Agent 行为采集</span><strong>{{hasHeartbeat(row)?(row.mode==='live'?'实时采集':row.mode):'尚未收到 Agent 上报'}}</strong><p v-if="!hasHeartbeat(row)" class="muted">SSH 登录成功后，仍需在目标 Linux 主机运行采集 Agent，才能查看事件与告警。</p></div></div>
      <details v-if="hasHeartbeat(row)"><summary>查看上报健康信息</summary><pre>{{JSON.stringify(row.health,null,2)}}</pre></details>
      <details v-if="actor.role==='admin'" class="host-agent-settings"><summary>Agent 配置</summary><p class="muted">生成新上报凭据会使这台主机的旧凭据失效。请同步更新目标 Agent 配置。</p><button class="secondary" @click="hostCredential(row)" :disabled="busy">生成新的 Agent 凭据</button></details>
     </article>
    </div>
   </section>

   <section v-if="page==='告警中心'&&!selected">
    <form class="filter-panel" @submit.prevent="applyFilters"><div class="filters"><label>行为类别<select v-model="category" aria-label="告警类别"><option value="">全部类别</option><option v-for="(label,k) in categories" :key="k" :value="k">{{label}}</option></select></label><label>复核状态<select v-model="state" aria-label="处置状态"><option value="">全部状态</option><option v-for="s in ['new','triaged','confirmed','false_positive','archived']" :key="s" :value="s">{{statusLabel(s)}}</option></select></label><label>证据有效性<select v-model="matchState" aria-label="证据有效性"><option value="matched">当前匹配</option><option value="invalidated">已纠正的历史告警</option><option value="all">全部证据状态</option></select></label></div><div class="filter-actions"><span class="filter-note">{{filtersDirty?'筛选条件已修改，点击筛选后生效。':'历史告警保留原始依据，复核时请关注证据版本。'}}</span><button type="button" class="text" @click="resetFilters" :disabled="busy">清空筛选</button><button :disabled="busy"><UiIcon name="sliders"/>筛选</button></div></form>
    <div class="table-wrap"><div class="table-toolbar"><h2>告警列表</h2><span>已加载 {{items.length}} 条<small class="mobile-scroll-hint">左右滑动查看全部列</small></span></div><table><thead><tr><th>行为 / 告警标识</th><th>证据与风险</th><th>关联主体</th><th>复核状态</th><th>证据版本</th><th>操作</th></tr></thead><tbody><tr v-for="row in items" :key="row.id"><td><strong>{{categories[row.category]}}</strong><small class="mono" :title="row.id">{{shortId(row.id)}}</small></td><td><span class="badge">{{evidenceLabel(row.evidence_level)}}</span><small :class="tone(row.severity)">{{severityLabel(row.severity)}}</small></td><td class="mono"><span v-for="id in row.subject_ids" :key="id" class="identity" :title="id">{{shortId(id)}}</span></td><td><span class="status-pill" :class="tone(row.status)">{{statusLabel(row.status)}}</span><small>{{row.status}}</small><small v-if="row.match_status==='invalidated'" class="tone-warning">后续证据已纠正</small></td><td>v{{row.evidence_version}}<small>复核 v{{row.review_version}}</small></td><td><button class="text table-action" @click="detail(row.id)">查看证据<UiIcon name="arrow"/></button></td></tr></tbody></table></div>
   </section>

   <section v-if="page==='告警中心'&&selected" class="detail">
    <div class="detail-top detail-toolbar"><button class="secondary" @click="backToList"><UiIcon name="back"/>返回列表</button><div class="action-row"><button class="text" @click="focusSection('observed-evidence')">查看证据</button><button class="text" @click="focusSection('review-panel')">{{actor.role==='viewer'?'复核状态':'填写复核'}}</button><button class="secondary" @click="exportReport"><UiIcon name="download"/>导出证据报告</button></div></div>
    <article class="panel detail-summary"><div class="section-heading"><div><div class="section-kicker">{{selected.rule_id}} · 规则 v{{selected.rule_version}}</div><h2>{{categories[selected.category]}}</h2><p class="mono muted">{{selected.id}}</p></div><div class="action-row"><span class="badge">{{evidenceLabel(selected.evidence_level)}}</span><span class="status-pill" :class="tone(selected.status)">{{statusLabel(selected.status)}}</span><span :class="tone(selected.severity)">{{severityLabel(selected.severity)}}</span></div></div><p v-if="selected.match_status==='invalidated'" class="notice warning" data-testid="invalidated-alert">后续证据或规则重算已使此告警不再匹配。以下保留历史依据和人工复核；请结合当前证据重新判断。</p><div class="condition-grid"><div><h3><UiIcon name="check"/>{{selected.match_status==='invalidated'?'历史命中条件':'命中条件'}}</h3><ul class="condition-list"><li v-for="(c,i) in selected.matched_conditions" :key="i">{{conditionLabel(c)}}<small v-if="conditionLabel(c)!==c" class="mono">{{c}}</small></li></ul></div><div><h3><UiIcon name="search"/>证据缺口</h3><ul class="gap-list"><li v-for="(c,i) in selected.missing_conditions" :key="i">{{conditionLabel(c)}}<small v-if="conditionLabel(c)!==c" class="mono">{{c}}</small></li></ul><p v-if="!selected.missing_conditions?.length" class="muted">规则未列出额外缺口，仍需核对事实及来源。</p></div></div></article>
    <div class="detail-columns"><div class="evidence-column">
     <article id="observed-evidence" class="panel section-anchor"><div class="section-heading"><div><div class="section-kicker">01 / 核对关联</div><h2>已观测关系</h2></div><button class="secondary" @click="graphExpanded=true;act(()=>drawGraph())" :disabled="busy">展开已观测关系</button></div><p class="muted">点击连线查看原始事件。时间邻近与模型假设不会形成观测边。</p><p v-if="graphTruncated" class="notice warning">关系图已达到节点或边上限，原始事件仍可检索。</p><div ref="graphEl" class="graph" data-testid="evidence-graph"></div><details class="relation-list"><summary>关系记录 · {{graphEdges.length}} 条</summary><button class="text evidence-link" v-for="edge in graphEdges" :key="edge.edge_id" @click="evidence(edge.event_ids[0])">关系 {{edge.edge_type}} · {{edge.edge_id}}</button></details></article>
     <article class="panel"><div class="section-kicker">02 / 核对事实</div><h2>观测事实与原始事件</h2><div v-for="(f,i) in selected.facts" :key="f.fact_id" class="fact"><span class="fact-index">{{String(Number(i)+1).padStart(2,'0')}}</span><div><p class="fact-heading"><strong>{{actionLabel(f.action)}}</strong><span class="status-pill" :class="tone(f.result?.status)">{{statusLabel(f.result?.status)}}</span><span v-if="f.result?.return_value!==undefined&&f.result?.return_value!==null" class="muted">返回值 {{f.result.return_value}}</span></p><div class="fact-identities"><span :title="f.subject_id"><small>主体</small>{{entityDisplay(f.subject_id)}}</span><UiIcon name="arrow"/><span :title="f.object_id"><small>对象</small>{{entityDisplay(f.object_id)}}</span></div><div class="evidence-links"><button class="text evidence-link" v-for="id in f.event_ids" :key="id" :title="id" @click="evidence(id)"><UiIcon name="file"/>{{shortId(id)}}</button></div><details><summary>完整事实与对象标识</summary><pre>{{JSON.stringify(f,null,2)}}</pre></details></div></div><details><summary>全部种子事件 · {{selected.seed_event_ids.length}} 条</summary><button class="text evidence-id" v-for="id in selected.seed_event_ids" :key="id" @click="evidence(id)">{{id}}</button></details></article>
     <article class="panel"><div class="section-kicker">03 / 辅助判断</div><h2>证据分析</h2><p class="muted">模型只读告警快照。解释需要核验，未配置模型时仍可查看规范化事实。</p><div class="analysis-actions action-row"><button v-if="actor.role!=='viewer'" @click="startAnalysis" :disabled="busy||selected.match_status==='invalidated'"><UiIcon name="play"/>发起分析</button><button class="secondary" v-if="analysis" @click="refreshAnalysis" :disabled="busy">刷新分析</button><button class="text" v-if="analysis&&actor.role!=='viewer'&&['queued','running','retry_wait'].includes(analysis.status)" @click="cancelAnalysis" :disabled="busy">取消分析</button></div><div class="analysis-history"><button class="text" v-for="j in selected.analyses" :key="j.id" @click="loadAnalysis(j.id)">已保存分析 {{j.status}} · {{shortId(j.id)}}</button></div><div v-if="analysis"><p v-if="!analysis.evidence_current" class="notice warning" data-testid="stale-analysis">此分析基于证据版本 {{analysis.snapshot_evidence_version}}；当前版本 {{analysis.current_evidence_version}}。旧快照结论仅供历史复核。</p><div class="analysis-meta"><span class="status-pill" :class="tone(analysis.status)">{{statusLabel(analysis.status)}}</span><span>{{analysis.status}} · {{providerLabel(analysis.provider_mode)}} · {{analysis.model}}</span><small v-if="analysis.error_code">{{analysis.error_code}}</small></div><div v-if="analysis.result"><h3>模型摘要 · 生成文本</h3><p>{{analysis.result.summary}}</p><h3>规范化事实</h3><div v-for="(f,i) in analysis.result.facts" :key="i"><p>{{f.text}}</p><button class="text evidence-link" v-for="id in f.event_ids" :key="id" :title="id" @click="evidence(id)">{{shortId(id)}}</button></div><h3>假设与待验证条件</h3><p v-for="(h,i) in analysis.result.hypotheses" :key="i">{{h.text}} · {{h.missing_evidence}}</p><h3>证据缺口</h3><p v-for="(g,i) in analysis.result.evidence_gaps" :key="i">{{g.code}} · {{g.description}}</p></div><div v-else><p v-for="(f,i) in analysis.template_facts" :key="i">{{f.text}}</p></div><details><summary>工具审计与预算</summary><pre>{{JSON.stringify({audit:analysis.tool_audit,budget:analysis.budget},null,2)}}</pre></details></div></article>
    </div><div class="review-column"><article id="review-panel" class="panel section-anchor"><div class="section-kicker">04 / 记录结论</div><h2>人工复核</h2><div class="summary-strip"><span>当前状态</span><span class="status-pill" :class="tone(selected.status)">{{statusLabel(selected.status)}}</span><small>{{selected.status}}</small></div><div v-if="reviewConflict" class="notice warning" data-testid="review-conflict"><p>其他复核已更新，当前草稿基于旧版本。请核对最新结论后重新填写。</p><button class="secondary" @click="acceptReviewVersion">采用最新状态并清空草稿</button></div><form v-if="actor.role!=='viewer'" class="review-form" @submit.prevent="feedback"><label>复核结论<select v-model="reviewState" aria-label="复核结论"><option v-for="s in ['triaged','confirmed','false_positive','archived']" :key="s" :value="s">{{statusLabel(s)}}</option></select></label><label>判断依据<textarea v-model="reason" placeholder="说明核对了哪些证据，以及判断理由…" aria-label="复核原因" required></textarea></label><button :disabled="busy||!reason.trim()||reviewConflict"><UiIcon name="check"/>保存复核</button></form><p v-else class="muted">当前为只读账号，可查看证据和已有分析。复核结论由分析员或管理员填写。</p><p class="muted">证据版本 {{selected.evidence_version}} · 复核版本 {{selected.review_version}}<br>并发更新会拒绝覆盖，模型不修改复核状态。</p></article><div class="workflow-note"><UiIcon name="shield"/><p>先核对主体身份与操作结果。打开不等于读取，连接等待不等于已建立。</p></div></div></div>
   </section>

   <section v-if="page==='规则管理'">
    <div class="workflow-note"><UiIcon name="sliders"/><div><strong>编辑候选 → 运行回归 → 填写理由 → 启用版本</strong><p>当前生效规则持续运行，候选版本验证通过后再切换。</p></div></div>
    <article v-for="r in items" :key="r.id" class="panel rule"><div class="rule-heading"><div><div class="section-kicker">{{r.rule_id}}</div><h2>{{({'DET-RS-01':'反向 Shell 候选','DET-SF-01':'敏感文件访问','DET-DX-01':'疑似下载执行','DET-WX-01':'Web 命令执行'} as Record<string,string>)[r.rule_id]||r.rule_id}} <small>v{{r.version}}</small></h2><span class="badge">{{r.active?'当前生效':'候选版本'}}</span> <span class="muted">回归：{{statusLabel(r.regression.status||'not_run')}}</span></div><div class="rule-actions"><button class="secondary" v-if="actor.role!=='viewer'" @click="replayRule(r)" :disabled="busy">固定样例回归</button><button class="secondary" v-if="actor.role==='admin'" @click="editRule(r)" :disabled="busy">编辑候选</button><button v-if="actor.role==='admin'&&!r.active" @click="activateRule(r)" :disabled="busy||!reason.trim()||r.regression.status!=='pass'">启用</button></div></div><details><summary>版本配置与回归结果</summary><pre>{{JSON.stringify({config:r.config,regression:r.regression},null,2)}}</pre></details></article>
    <label v-if="actor.role==='admin'" class="panel rule-reason">启用理由<input v-model="reason" placeholder="说明本次启用的变更与依据（必填）" aria-label="规则启用理由"></label><article v-if="selected&&actor.role==='admin'" id="rule-editor" class="panel rule-editor"><div class="section-heading"><h2>创建候选版本 · {{selected.rule_id}}</h2><button class="text" @click="backToList">取消编辑</button></div><p class="muted">保存后还需运行固定样例回归，当前生效版本不会立即改变。</p><form @submit.prevent="createRule"><textarea class="code-edit" v-model="ruleDraft" aria-label="规则配置" spellcheck="false"></textarea><button :disabled="busy||!ruleDraft.trim()">创建候选</button></form></article>
   </section>

   <section v-if="page==='检测队列'&&actor.role==='admin'">
    <form class="filter-panel" @submit.prevent="applyFilters"><div class="filters"><label>任务状态<select v-model="taskState" aria-label="检测任务状态"><option value="">全部状态</option><option v-for="s in ['queued','retry_wait','blocked','succeeded']" :key="s" :value="s">{{statusLabel(s)}}</option></select></label><label class="grow">重试理由<input v-model="taskReason" aria-label="检测重试理由" placeholder="说明已排查并解决的问题"></label></div><div class="filter-actions"><span class="filter-note">{{filtersDirty?'条件已修改，点击筛选任务生效。':'重试保留原始证据，不扩大 10,000 事件的分区上限。'}}</span><button type="button" class="text" @click="resetFilters">清空筛选</button><button :disabled="busy">筛选任务</button></div></form><div class="table-wrap"><div class="table-toolbar"><h2>检测任务与恢复</h2><span>{{items.length}} 条已加载</span></div><table><thead><tr><th>任务 / 主机</th><th>状态</th><th>尝试 / 事件</th><th>错误原因</th><th>操作</th></tr></thead><tbody><tr v-for="row in items" :key="row.id"><td class="mono">{{row.id}}<small :title="row.partition.host">{{shortId(row.partition.host)}}</small></td><td><span class="status-pill" :class="tone(row.status)">{{statusLabel(row.status)}}</span><small>{{row.status}}</small></td><td>{{row.attempts}} 次 / {{row.event_count}} 条</td><td>{{row.error_code||'—'}}</td><td><button v-if="['blocked','retry_wait'].includes(row.status)" @click="retryTask(row)" :disabled="!taskReason.trim()||busy">重新排队</button><span v-else class="muted">无需重试</span></td></tr></tbody></table></div>
   </section>

   <section v-if="page==='回放'" class="replay-layout"><article class="panel replay-picker"><div class="section-kicker">隔离实验</div><h2>选择一个场景，开始复核</h2><p>回放会创建独立数据空间，保留数据原始来源。检测完成后，可以在告警中心查看证据。</p><form @submit.prevent="replay"><label>已登记数据集<select v-model="datasetId" aria-label="回放数据集"><option v-for="d in datasets" :key="d.dataset_id" :value="d.dataset_id">{{d.dataset_id}} · {{d.source_origin}}</option></select></label><button v-if="actor.role!=='viewer'" :disabled="busy||!datasetId"><UiIcon name="play"/>创建隔离回放</button><p v-else class="notice">只读账号可查看已有回放，创建回放需要分析员或管理员权限。</p></form><p v-if="!datasets.length&&!busy" class="muted">暂无可用的已登记数据集。</p></article><article class="panel replay-steps"><h2>回放后会发生什么</h2><ol><li><strong>校验并写入数据</strong><p>核对登记摘要，将事件写入隔离空间。</p></li><li><strong>运行规则检测</strong><p>由独立检测进程生成候选告警，可能需要稍后刷新。</p></li><li><strong>核对证据并复核</strong><p>查看关系与原始事件，记录人工判断。</p></li></ol><div class="notice warning">回放用于验证流程，不能代替真实内核采集或真实模型验收。</div></article></section>

   <div class="empty-state" data-testid="empty-state" v-if="!busy&&!error&&!selected&&items.length===0&&!['回放','总览'].includes(page)"><div class="empty-icon"><UiIcon :name="navIcons[page]"/></div><h2>{{page==='主机'?'还没有接入主机':'没有符合条件的记录'}}</h2><p>{{page==='主机'?'管理员可点击“添加 SSH 主机”连接目标终端，也可展开“手动配置 Agent”创建采集上报身份。':'检查当前数据空间和筛选条件。实时采集需要主机上报，也可先体验隔离回放。'}}</p><div class="action-row"><button v-if="['告警中心','事件检索','检测队列'].includes(page)" class="secondary" @click="resetFilters">重置并查看全部</button><button class="text" @click="page='回放'">查看回放场景<UiIcon name="arrow"/></button></div></div>
   <div v-if="page!=='事件检索'&&nextCursor&&!selected" class="pagination"><span class="muted">已加载 {{items.length}} 条，仍有更多结果</span><button class="secondary" @click="act(()=>load(true))" :disabled="busy">加载下一页</button></div><p class="muted" v-if="truncated&&!nextCursor">结果达到本次查询上限，请缩小筛选范围。</p>
   <Teleport to="body"><div v-if="raw" class="modal-backdrop" @click.self="showRaw(null)"><div role="dialog" aria-modal="true" aria-labelledby="raw-title" tabindex="-1" class="modal"><div class="dialog-header"><div><div class="section-kicker">原始证据</div><h2 id="raw-title">原始事件</h2></div><button class="secondary" @click="showRaw(null)"><UiIcon name="close"/>关闭</button></div><div class="raw-summary"><strong>{{raw.event_type}}</strong><span class="status-pill" :class="tone(raw.result?.status)">{{statusLabel(raw.result?.status)}}</span><span>{{formatTime(raw.event_time_wall)}}</span></div><p class="mono raw-meta">{{raw.event_id}}</p><pre>{{JSON.stringify(raw,null,2)}}</pre><small>保留原始字段与结果语义 · 按 Esc 关闭</small></div></div></Teleport>
   <SshConnect v-if="sshOpen&&actor.role==='admin'&&page==='主机'" :host="sshHost" @close="closeSSH" @connected="refreshHosts" @disconnected="refreshHosts" @credentials-changed="refreshHosts"/>
   <footer class="page-footer"><span><UiIcon name="shield"/>主机证据平台</span><span>观测事实可回查 · 候选告警需复核</span></footer>
  </main>
 </div>
</template>
