<script setup lang="ts">
import {ref,computed,onMounted,nextTick,watch} from 'vue';
import type cytoscape from 'cytoscape';
import type {EChartsType} from 'echarts/core';
import {api,type Row} from './api';
const actor=ref<Row|null>(null),page=ref('总览'),space=ref('live'),username=ref(''),password=ref('');
const busy=ref(false),error=ref(''),notice=ref(''),items=ref<Row[]>([]),nextCursor=ref<string|null>(null),truncated=ref(false);
const selected=ref<Row|null>(null),raw=ref<Row|null>(null),analysis=ref<Row|null>(null),reason=ref(''),reviewState=ref('triaged');
const eventType=ref(''),eventResult=ref(''),hostFilter=ref(''),procFilter=ref(''),objectFilter=ref(''),category=ref(''),state=ref(''),matchState=ref('matched');
const ruleDraft=ref(''),newHostName=ref(''),credential=ref<Row|null>(null),datasets=ref<Row[]>([]),datasetId=ref('');
const taskState=ref(''),taskReason=ref('');
const graphEdges=ref<Row[]>([]),graphExpanded=ref(false),graphTruncated=ref(false);
const graphEl=ref<HTMLElement>(),chartEl=ref<HTMLElement>();
let graph:cytoscape.Core|undefined,chart:EChartsType|undefined;
let sessionGeneration=0,listGeneration=0,selectionGeneration=0,analysisGeneration=0,rawGeneration=0,graphGeneration=0,credentialGeneration=0;
const pending=new Map<number,number>();
const tabs=computed(()=>['总览','主机','事件检索','告警中心','规则管理','回放',...(actor.value?.role==='admin'?['检测队列']:[])]);
const categories:Record<string,string>={reverse_shell:'反向 Shell 候选',sensitive_file:'敏感文件访问',download_execute:'疑似下载执行',web_command:'Web 命令执行'};
function stamp(){const session=sessionGeneration,view=page.value,dataSpace=space.value;return ()=>session===sessionGeneration&&view===page.value&&dataSpace===space.value;}
function clearSelection(){selectionGeneration++;analysisGeneration++;rawGeneration++;graphGeneration++;selected.value=null;raw.value=null;analysis.value=null;graphEdges.value=[];graphTruncated.value=false;graph?.destroy();graph=undefined;}
function backToList(){clearSelection();}
function showRaw(row:Row|null){rawGeneration++;raw.value=row;}
function hideCredential(){credentialGeneration++;credential.value=null;}
async function act(fn:()=>Promise<void>){
 const generation=sessionGeneration,current=stamp();pending.set(generation,(pending.get(generation)||0)+1);busy.value=true;error.value='';notice.value='';
 try{await fn();}catch(e){if(current())error.value=String(e);}finally{const count=(pending.get(generation)||1)-1;if(count)pending.set(generation,count);else pending.delete(generation);busy.value=(pending.get(sessionGeneration)||0)>0;}
}
async function login(){
 const generation=++sessionGeneration;
 await act(async()=>{await api('/auth/session','POST',{username:username.value,password:password.value});if(generation!==sessionGeneration)return;password.value='';const result=await api('/auth/session');if(generation!==sessionGeneration)return;actor.value=result;await load();});
}
async function logout(){
 sessionGeneration++;listGeneration++;clearSelection();hideCredential();actor.value=null;items.value=[];datasets.value=[];nextCursor.value=null;truncated.value=false;taskReason.value='';reason.value='';ruleDraft.value='';password.value='';error.value='';notice.value='';page.value='总览';space.value='live';matchState.value='matched';
 await act(async()=>{await api('/auth/session','DELETE');});
}
async function load(append=false){
 const current=stamp(),generation=++listGeneration;clearSelection();
 if(!append){items.value=[];nextCursor.value=null;truncated.value=false;}
 const valid=()=>current()&&generation===listGeneration;
 let url='';const params=new URLSearchParams({limit:'100'});
 if(append&&nextCursor.value)params.set('cursor',nextCursor.value);
 if(page.value==='主机')url='/hosts';
 else if(page.value==='检测队列'){url='/detection-tasks';params.set('space',space.value);if(taskState.value)params.set('status',taskState.value);}
 else if(page.value==='规则管理')url='/rules';
 else if(page.value==='回放'){const result=await api('/replay-datasets');if(!valid())return;datasets.value=result.items;datasetId.value=datasets.value[0]?.dataset_id||'';items.value=[];return;}
 else {params.set('space',space.value);url=page.value==='事件检索'?'/events':'/alerts';
  if(url==='/events'){for(const [k,v] of [['host_id',hostFilter.value],['proc_uid',procFilter.value],['object_id',objectFilter.value],['event_type',eventType.value],['result',eventResult.value]])if(v)params.set(k,v);}
  else {if(category.value)params.set('category',category.value);if(state.value)params.set('status',state.value);params.set('match_status',page.value==='总览'?'matched':matchState.value);}
 }
 const result=await api(url+'?'+params);if(!valid())return;items.value=append?[...items.value,...result.items]:result.items;nextCursor.value=result.next_cursor;truncated.value=result.truncated;
 if(page.value==='总览'){
  await nextTick();const charts=await import('./charts');if(!valid()||!chartEl.value)return;chart?.dispose();chart=charts.init(chartEl.value);
  chart.setOption({tooltip:{},xAxis:{type:'category',data:Object.values(categories),axisLabel:{interval:0,fontSize:11}},yAxis:{type:'value',minInterval:1},series:[{type:'bar',data:Object.keys(categories).map(k=>items.value.filter(x=>x.category===k).length),itemStyle:{color:'#308c7a'},barMaxWidth:36}],grid:{left:35,right:18,top:25,bottom:35}});
 }
}
async function detail(id:string){
 clearSelection();const current=stamp(),generation=selectionGeneration;
 await act(async()=>{const result=await api('/alerts/'+encodeURIComponent(id));if(!current()||generation!==selectionGeneration)return;selected.value=result;graphExpanded.value=false;reviewState.value=result.status||'triaged';reason.value='';await nextTick();await drawGraph();});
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
 graphTruncated.value=g.truncated;graphEdges.value=g.edges;graph?.destroy();graph=cytoscapeModule.default({container,elements:[...g.items.map((n:Row)=>({data:{id:n.id,label:n.exe_path||n.path_display||n.entity_uid,kind:n.kind}})),...g.edges.map((e:Row)=>({data:{id:e.edge_id,source:e.source,target:e.target,label:e.edge_type,event_ids:e.event_ids}}))],layout:{name:'breadthfirst',directed:true,padding:24},style:[{selector:'node',style:{'background-color':'#308c7a','label':'data(label)','font-size':9,'text-wrap':'wrap','text-max-width':'100px'}},{selector:'edge',style:{width:2,'line-color':'#819a96','target-arrow-color':'#819a96','target-arrow-shape':'triangle','curve-style':'bezier','label':'data(label)','font-size':9}}]});graph.on('tap','edge',(evt)=>evidence(evt.target.data('event_ids')[0]));
}
function analysisFence(){
 const current=stamp(),selection=selectionGeneration,generation=++analysisGeneration,alertId=selected.value?.id;
 return {alertId,valid:()=>current()&&selection===selectionGeneration&&generation===analysisGeneration&&selected.value?.id===alertId};
}
async function fetchAnalysis(id:string,fence:ReturnType<typeof analysisFence>){const result=await api('/analyses/'+encodeURIComponent(id));if(fence.valid()&&result.alert_id===fence.alertId)analysis.value=result;}
async function loadAnalysis(id:string){if(!selected.value)return;const fence=analysisFence();analysis.value=null;await act(()=>fetchAnalysis(id,fence));}
async function startAnalysis(){if(!selected.value||selected.value.match_status==='invalidated')return;const fence=analysisFence();analysis.value=null;await act(async()=>{const result=await api('/alerts/'+fence.alertId+'/analyses','POST',{}, {'Idempotency-Key':crypto.randomUUID()});if(fence.valid())await fetchAnalysis(result.id,fence);});}
async function refreshAnalysis(){if(analysis.value)await loadAnalysis(analysis.value.id);}
async function cancelAnalysis(){if(!analysis.value)return;const id=analysis.value.id,fence=analysisFence();await act(async()=>{await api('/analyses/'+id+'/cancel','POST');if(fence.valid())await fetchAnalysis(id,fence);});}
async function feedback(){
 if(!selected.value)return;const current=stamp(),selection=selectionGeneration,id=selected.value.id,body={status:reviewState.value,reason:reason.value,version:selected.value.review_version};
 await act(async()=>{const result=await api('/alerts/'+id+'/feedback','POST',body);if(current()&&selection===selectionGeneration&&selected.value?.id===id){selected.value={...selected.value,...result};notice.value='复核已保存，刷新后仍可查询';}});
}
async function createRule(){if(!selected.value)return;const current=stamp(),rule=selected.value.rule_id,draft=ruleDraft.value;await act(async()=>{const r=await api('/rules/'+rule+'/versions','POST',JSON.parse(draft));if(!current())return;await load();if(current())notice.value='候选版本已创建：'+r.id;});}
async function replayRule(r:Row){const current=stamp();await act(async()=>{const x=await api('/rule-versions/'+encodeURIComponent(r.id)+'/replays','POST');if(!current())return;await load();if(current())notice.value='回归结果：'+x.status;});}
async function activateRule(r:Row){const current=stamp(),body={reason:reason.value};await act(async()=>{await api('/rule-versions/'+encodeURIComponent(r.id)+'/activate','POST',body);if(!current())return;await load();if(current())notice.value='规则版本已启用';});}
async function replay(){const current=stamp(),dataset=datasetId.value;await act(async()=>{const r=await api('/replay-runs','POST',{dataset_id:dataset});if(!current())return;space.value=r.space;page.value='告警中心';await nextTick();notice.value='回放已入库，等待独立检测 Worker';});}
async function registerHost(){hideCredential();const current=stamp(),token=credentialGeneration,name=newHostName.value;await act(async()=>{const result=await api('/admin/hosts','POST',{name});if(current()&&token===credentialGeneration)credential.value=result;});}
async function retryTask(row:Row){const current=stamp(),body={reason:taskReason.value};await act(async()=>{await api('/detection-tasks/'+encodeURIComponent(row.id)+'/retry','POST',body);if(!current())return;taskReason.value='';await load();if(current())notice.value='检测任务已重新排队；原始事件与审计记录保留';});}
function exportReport(){if(!selected.value)return;const linked=analysis.value?.alert_id===selected.value.id?analysis.value:null;const url=URL.createObjectURL(new Blob([JSON.stringify({alert:selected.value,analysis:linked},null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download='evidence-report.json';a.click();URL.revokeObjectURL(url);}
watch([page,space],()=>{listGeneration++;clearSelection();hideCredential();if(actor.value)act(()=>load());});
onMounted(async()=>{const generation=sessionGeneration;try{const result=await api('/auth/session');if(generation!==sessionGeneration)return;actor.value=result;await act(()=>load());}catch{/* login remains available */}});
</script>


<template>
 <div v-if="!actor" class="login"><div class="login-card"><div class="eyebrow">HOST EVIDENCE / 01</div><h1>主机证据平台</h1><p>查看观测事实，复核行为关联。</p><form @submit.prevent="login"><label>用户名<input v-model="username" autocomplete="username" required></label><label>密码<input v-model="password" type="password" autocomplete="current-password" required></label><button :disabled="busy">登录</button></form><p class="error" role="alert">{{error}}</p><small>仅限本地或已配置 TLS 的实验环境</small></div></div>
 <div v-else class="layout">
  <aside><div class="brand">主机证据<span>Linux Host Security</span></div><nav><button v-for="tab in tabs" :key="tab" :class="{active:page===tab}" @click="page=tab">{{tab}}</button></nav><div class="sidebar-footer"><span>{{actor.username}}</span><small>{{actor.role}}</small><button @click="logout">退出登录</button></div></aside>
  <main><header><div><div class="eyebrow">OBSERVATION → EVIDENCE → REVIEW</div><h1>{{selected&&page==='告警中心'?'告警详情':page}}</h1></div><div class="mode"><span class="badge" :class="{replay:space!=='live'}">{{space==='live'?'LIVE':'REPLAY'}}</span><label>数据空间<input v-model.lazy="space" aria-label="数据空间"></label><button class="secondary" @click="act(()=>load())" :disabled="busy">刷新</button></div></header>
   <p v-if="error" class="error" role="alert">{{error}}</p><p v-if="notice" class="notice" role="status">{{notice}}</p><p v-if="busy" class="loading">正在读取证据…</p>
   <section v-if="page==='总览'" class="overview"><div class="cards"><article><small>当前空间</small><h2>{{space==='live'?'实时采集':'隔离回放'}}</h2><p>{{space}}</p></article><article><small>当前页告警</small><h2>{{items.length}}</h2><p>按真实 API 返回计数</p></article><article><small>待复核</small><h2>{{items.filter(x=>x.status==='new').length}}</h2><p>证据等级与处置状态独立</p></article></div><article class="panel"><h2>行为类别分布</h2><div ref="chartEl" class="chart"></div><p class="muted">统计范围为当前页；{{truncated?'结果被分页截断':'本次返回未截断'}}。模型失败不影响规则告警。</p></article></section>
   <section v-if="page==='事件检索'"><div class="filters"><input v-model="hostFilter" placeholder="主机 UUID" aria-label="主机过滤"><input v-model="procFilter" placeholder="进程实例" aria-label="进程过滤"><input v-model="objectFilter" placeholder="文件 / 连接身份" aria-label="对象过滤"><input v-model="eventType" placeholder="file.read / net.state" aria-label="事件类型"><input v-model="eventResult" placeholder="succeeded / pending" aria-label="操作结果"><button @click="act(()=>load())">检索</button></div><div class="table-wrap"><table><thead><tr><th>事件时间</th><th>类型 / 结果</th><th>主体 / 对象</th><th>来源</th><th></th></tr></thead><tbody><tr v-for="row in items" :key="row.event_id"><td>{{row.event_time_wall}}<small>{{row.event_time_mono_ns}} ns</small></td><td>{{row.event_type}}<small>{{row.result.status}}</small></td><td>{{row.proc_uid}}<small>{{row.object.path_display||row.object.connection_id||row.object.exe_path}}</small></td><td>{{row.data_origin}} / {{row.source_origin}}<small v-if="row.capture_quality.truncated">采集截断</small></td><td><button class="text" @click="showRaw(row)">原始事件</button></td></tr></tbody></table></div></section>
   <section v-if="page==='主机'"><div v-if="actor.role==='admin'" class="filters"><input v-model="newHostName" placeholder="新实验主机名称" aria-label="主机名称"><button @click="registerHost" :disabled="busy">注册主机</button></div><div v-if="credential&&actor.role==='admin'" class="notice"><p>凭据仅首次显示，请保存到主机的受保护配置。</p><pre>{{JSON.stringify(credential,null,2)}}</pre><button @click="hideCredential">已保存并隐藏</button></div><div class="host-grid"><article v-for="row in items" :key="row.id" class="panel"><span class="badge">{{row.mode}} · {{row.status}}</span><h2>{{row.name}}</h2><small>{{row.id}}</small><pre>{{JSON.stringify(row.health,null,2)}}</pre></article></div></section>
   <section v-if="page==='告警中心'&&!selected"><div class="filters"><select v-model="category" aria-label="告警类别"><option value="">全部类别</option><option v-for="(label,k) in categories" :value="k">{{label}}</option></select><select v-model="state" aria-label="处置状态"><option value="">全部状态</option><option v-for="s in ['new','triaged','confirmed','false_positive','archived']">{{s}}</option></select><select v-model="matchState" aria-label="证据有效性"><option value="matched">当前匹配</option><option value="invalidated">已纠正的历史告警</option><option value="all">全部证据状态</option></select><button @click="act(()=>load())">筛选</button></div><div class="table-wrap"><table><thead><tr><th>行为</th><th>证据与风险</th><th>主体</th><th>处置</th><th>版本</th><th></th></tr></thead><tbody><tr v-for="row in items" :key="row.id"><td>{{categories[row.category]}}<small>{{row.id}}</small></td><td><span class="badge">{{row.evidence_level}}</span><small>{{row.severity}}</small></td><td>{{row.subject_ids.join(', ')}}</td><td>{{row.status}}<small v-if="row.match_status==='invalidated'">后续证据已纠正</small></td><td>证据 {{row.evidence_version}}<small>复核 {{row.review_version}}</small></td><td><button class="text" @click="detail(row.id)">查看证据</button></td></tr></tbody></table></div></section>
   <section v-if="page==='告警中心'&&selected" class="detail"><div class="detail-top"><button class="secondary" @click="backToList">返回列表</button><button class="secondary" @click="exportReport">导出证据报告</button></div><article class="panel"><div class="eyebrow">{{selected.rule_id}} · {{selected.rule_version}}</div><h2>{{categories[selected.category]}}</h2><p><span class="badge">{{selected.evidence_level}}</span> {{selected.severity}} · {{selected.status}} · 证据版本 {{selected.evidence_version}}</p><p v-if="selected.match_status==='invalidated'" class="notice" data-testid="invalidated-alert">后续证据或规则重算已使此告警不再匹配。以下保留历史依据和人工复核；请结合当前证据重新判断。</p><h3>{{selected.match_status==='invalidated'?'历史命中条件':'命中条件'}}</h3><ul><li v-for="c in selected.matched_conditions">{{c}}</li></ul><h3>证据缺口</h3><ul><li v-for="c in selected.missing_conditions">{{c}}</li></ul></article><article class="panel"><h2>已观测关系</h2><p class="muted">点击连线查看原始事件。时间邻近与模型假设不会形成观测边。</p><button class="secondary" @click="graphExpanded=true;act(()=>drawGraph())">展开已观测关系</button><p class="muted" v-if="graphTruncated">关系图已达到节点或边上限，原始事件仍可检索。</p><div ref="graphEl" class="graph" data-testid="evidence-graph"></div><button class="text" v-for="edge in graphEdges" @click="evidence(edge.event_ids[0])">关系 {{edge.edge_type}} · {{edge.edge_id}}</button></article><article class="panel"><h2>后端规范化事实</h2><div v-for="f in selected.facts" :key="f.fact_id" class="fact"><p>{{f.text}}</p><button class="text" v-for="id in f.event_ids" @click="evidence(id)">{{id}}</button></div><h3>种子事件</h3><button class="text evidence-id" v-for="id in selected.seed_event_ids" @click="evidence(id)">{{id}}</button></article>
    <article class="panel"><h2>证据分析</h2><p>解释来源与规则证据独立；未配置模型时保留失败状态和事实模板。</p><button v-if="actor.role!=='viewer'" @click="startAnalysis" :disabled="busy||selected.match_status==='invalidated'">发起分析</button><button class="secondary" v-if="analysis" @click="refreshAnalysis">刷新分析</button><button class="secondary" v-if="analysis&&actor.role!=='viewer'&&['queued','running','retry_wait'].includes(analysis.status)" @click="cancelAnalysis">取消分析</button><button class="text" v-for="j in selected.analyses" @click="loadAnalysis(j.id)">已保存分析 {{j.status}} · {{j.id}}</button><div v-if="analysis"><p v-if="!analysis.evidence_current" class="notice" data-testid="stale-analysis">此分析基于证据版本 {{analysis.snapshot_evidence_version}}；当前版本 {{analysis.current_evidence_version}}。旧快照结论仅供历史复核。</p><p><span class="badge">{{analysis.status}}</span> 提供商模式：{{analysis.provider_mode}} · {{analysis.model}} · {{analysis.error_code}}</p><div v-if="analysis.result"><h3>模型摘要（生成文本）</h3><p>{{analysis.result.summary}}</p><h3>规范化事实</h3><div v-for="f in analysis.result.facts"><p>{{f.text}}</p><button class="text" v-for="id in f.event_ids" @click="evidence(id)">{{id}}</button></div><h3>假设与待验证条件</h3><p v-for="h in analysis.result.hypotheses">{{h.text}} · {{h.missing_evidence}}</p><h3>缺口</h3><p v-for="g in analysis.result.evidence_gaps">{{g.code}} · {{g.description}}</p></div><div v-else><p v-for="f in analysis.template_facts">{{f.text}}</p></div><details><summary>工具审计与预算</summary><pre>{{JSON.stringify({audit:analysis.tool_audit,budget:analysis.budget},null,2)}}</pre></details></div></article>
    <article v-if="actor.role!=='viewer'" class="panel"><h2>人工复核</h2><select v-model="reviewState" aria-label="复核结论"><option v-for="s in ['triaged','confirmed','false_positive','archived']">{{s}}</option></select><textarea v-model="reason" placeholder="复核原因（必填）" aria-label="复核原因"></textarea><button @click="feedback" :disabled="!reason.trim()">保存复核</button><p class="muted">版本 {{selected.review_version}}，并发更新会拒绝覆盖。模型不修改处置状态。</p></article>
   </section>
   <section v-if="page==='规则管理'"><article v-for="r in items" :key="r.id" class="panel rule"><div><h2>{{r.rule_id}} · v{{r.version}}</h2><span class="badge">{{r.active?'生效':'候选'}} · 回归 {{r.regression.status||'not_run'}}</span></div><div><button class="secondary" v-if="actor.role!=='viewer'" @click="replayRule(r)">固定样例回归</button><button class="secondary" v-if="actor.role==='admin'" @click="selected=r;ruleDraft=JSON.stringify(r.config,null,2)">编辑候选</button><button v-if="actor.role==='admin'&&!r.active" @click="activateRule(r)" :disabled="!reason.trim()||r.regression.status!=='pass'">启用</button></div><details><summary>版本配置与回归</summary><pre>{{JSON.stringify({config:r.config,regression:r.regression},null,2)}}</pre></details></article><input v-if="actor.role==='admin'" v-model="reason" placeholder="启用理由（必填）" aria-label="规则启用理由"><article v-if="selected&&actor.role==='admin'" class="panel"><h2>创建候选版本</h2><textarea class="code-edit" v-model="ruleDraft" aria-label="规则配置"></textarea><button @click="createRule">创建候选</button></article></section>
   <section v-if="page==='检测队列'&&actor.role==='admin'" class="panel"><h2>检测任务与恢复</h2><p>失败会持久退避；阻塞任务保留原始证据。容量超限需先处理分区，重试不会扩大10,000事件上限。</p><div class="filters"><select v-model="taskState" aria-label="检测任务状态"><option value="">全部状态</option><option v-for="s in ['queued','retry_wait','blocked','succeeded']">{{s}}</option></select><button @click="act(()=>load())">筛选任务</button></div><label>重试理由<input v-model="taskReason" aria-label="检测重试理由" placeholder="先说明已解决的原因"></label><div class="table-wrap"><table><thead><tr><th>任务 / 主机</th><th>状态</th><th>尝试 / 事件</th><th>错误</th><th></th></tr></thead><tbody><tr v-for="row in items" :key="row.id"><td>{{row.id}}<small>{{row.partition.host}}</small></td><td>{{row.status}}</td><td>{{row.attempts}} / {{row.event_count}}</td><td>{{row.error_code||'—'}}</td><td><button v-if="['blocked','retry_wait'].includes(row.status)" @click="retryTask(row)" :disabled="!taskReason.trim()||busy">重新排队</button></td></tr></tbody></table></div></section>
   <section v-if="page==='回放'" class="panel"><h2>受控数据集</h2><p>仅允许已登记且摘要匹配的数据集。回放进入独立空间，保留原始来源；不读取任意文件。</p><select v-model="datasetId" aria-label="回放数据集"><option v-for="d in datasets" :value="d.dataset_id">{{d.dataset_id}} · {{d.source_origin}}</option></select><button v-if="actor.role!=='viewer'" @click="replay">创建隔离回放</button></section>
   <p class="empty" v-if="!busy&&!selected&&items.length===0&&!['回放','总览'].includes(page)">暂无数据。实时空间需要真实采集；合成数据请使用隔离回放。</p><button class="secondary" v-if="nextCursor&&!selected" @click="act(()=>load(true))">加载下一页</button><p class="muted" v-if="truncated">结果已分页截断，展开后继续查看。</p>
   <Teleport to="body"><div role="dialog" aria-modal="true" class="modal" v-if="raw"><div class="dialog-header"><h2>原始事件</h2><button class="secondary" @click="showRaw(null)">关闭</button></div><pre>{{JSON.stringify(raw,null,2)}}</pre></div></Teleport>
   <footer>观测事实由后端证据生成 · 候选不等于确认攻击 · 仅实验用途</footer>
  </main>
 </div>
</template>
