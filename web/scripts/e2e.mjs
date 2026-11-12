import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
const credentials=JSON.parse(process.env.E2E_CREDENTIALS),out=process.env.EVIDENCE_DIR;
const browser=await chromium.launch({headless:true,executablePath:process.env.E2E_BROWSER_EXECUTABLE});
const context=await browser.newContext({baseURL:'http://127.0.0.1:5173',viewport:{width:1440,height:1000}}),page=await context.newPage();
const failures=[];page.on('pageerror',e=>failures.push(String(e)));
let loginCaptured=false;
async function settled(){
 const refresh=page.getByRole('button',{name:'刷新',exact:true});
 await refresh.waitFor();
 for(let i=0;i<200;i++){if(!await refresh.isDisabled())return;await page.waitForTimeout(50);}
 assert.fail('The page did not finish its pending operation');
}
async function screenshot(name){await settled();await page.screenshot({path:path.join(out,name+'.png'),fullPage:true});}
async function assertViewportFits(label){
 const sizes=await page.evaluate(()=>({content:document.documentElement.scrollWidth,viewport:document.documentElement.clientWidth}));
 assert.ok(sizes.content<=sizes.viewport+1,label+': page overflows horizontally '+JSON.stringify(sizes));
}

async function login(role,navigate=true){if(navigate)await page.goto('http://127.0.0.1:5173');if(!loginCaptured){await page.getByLabel('用户名',{exact:true}).waitFor();await page.screenshot({path:path.join(out,'login.png'),fullPage:true});loginCaptured=true;}await page.getByLabel('用户名',{exact:true}).fill('e2e-'+role);await page.getByLabel('密码',{exact:true}).fill(credentials[role]);await page.getByRole('button',{name:'登录',exact:true}).click();await page.getByRole('button',{name:'总览',exact:true}).waitFor();}
async function replaySpace(){await page.getByLabel('数据空间',{exact:true}).fill(process.env.E2E_SPACE);await page.getByLabel('数据空间',{exact:true}).press('Tab');await page.getByRole('button',{name:'告警中心',exact:true}).click();await page.getByRole('button',{name:'查看证据',exact:true}).first().waitFor();}
try{
 await login('analyst');await screenshot('overview');await replaySpace();await screenshot('alerts');
 // A populated overview is distinct from the empty live space and uses API data.
 await page.getByRole('button',{name:'总览',exact:true}).click();await screenshot('overview-populated');
 const triageRequest=page.waitForRequest(r=>r.url().includes('/api/v1/alerts?')&&new URL(r.url()).searchParams.get('status')==='new');
 await page.getByRole('button',{name:'去复核',exact:true}).click();await triageRequest;await page.getByRole('button',{name:'查看证据',exact:true}).first().waitFor();assert.equal(await page.getByLabel('处置状态',{exact:true}).inputValue(),'new');
 await page.getByRole('button',{name:'清空筛选',exact:true}).click();await settled();
 await page.getByRole('button',{name:'总览',exact:true}).click();await settled();
 const expectedAlert=(await (await page.request.get('/api/v1/alerts?space='+process.env.E2E_SPACE)).json()).items[0];
 const recentDetail=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/v1/alerts/'+expectedAlert.id);
 await page.locator('.recent-row').first().click();assert.equal((await recentDetail).status(),200);await settled();await page.getByRole('heading',{name:'告警详情',exact:true}).waitFor();
 await page.getByRole('button',{name:'返回列表',exact:true}).click();
 await page.getByRole('button',{name:'事件检索',exact:true}).click();await page.getByRole('button',{name:'原始事件',exact:true}).first().waitFor();await screenshot('events');
 const beforeFilter=await page.getByRole('button',{name:'原始事件',exact:true}).count();assert.ok(beforeFilter>0);
 await page.getByLabel('进程过滤',{exact:true}).fill('no-such-process-browser-fixture');
 assert.equal(await page.getByRole('button',{name:'原始事件',exact:true}).count(),beforeFilter);
 const filtered=page.waitForResponse(r=>r.url().includes('/api/v1/events?')&&new URL(r.url()).searchParams.get('proc_uid')==='no-such-process-browser-fixture');
 await page.getByLabel('进程过滤',{exact:true}).press('Enter');assert.equal((await filtered).status(),200);await settled();
 await page.getByTestId('empty-state').waitFor();assert.equal(await page.getByRole('button',{name:'原始事件',exact:true}).count(),0);await screenshot('events-empty');
 await page.getByRole('button',{name:'清空筛选',exact:true}).click();await page.getByRole('button',{name:'原始事件',exact:true}).first().waitFor();
 assert.equal(await page.getByLabel('进程过滤',{exact:true}).inputValue(),'');
 const rawTrigger=page.getByRole('button',{name:'原始事件',exact:true}).first();await rawTrigger.click();await page.getByRole('dialog').locator('pre').waitFor();
 await page.keyboard.press('Escape');await page.getByRole('dialog').waitFor({state:'hidden'});assert.equal(await rawTrigger.evaluate(el=>el===document.activeElement),true);
 assert.notEqual(await page.evaluate(()=>document.body.style.overflow),'hidden');
 await page.getByRole('button',{name:'主机',exact:true}).click();await screenshot('hosts');
 await page.getByRole('button',{name:'回放',exact:true}).click();await page.getByLabel('回放数据集',{exact:true}).locator('option').first().waitFor({state:'attached'});await screenshot('replay');
 await page.getByRole('button',{name:'告警中心',exact:true}).click();await page.getByRole('button',{name:'查看证据',exact:true}).first().click();
 // Refresh retains the selected alert and the unsaved review draft.
 await page.getByLabel('复核原因').fill('刷新后保留的复核草稿');
 const refreshed=page.waitForResponse(r=>/\/api\/v1\/alerts\/[^/?]+$/.test(new URL(r.url()).pathname));
 await page.getByRole('button',{name:'刷新',exact:true}).click();assert.equal((await refreshed).status(),200);await settled();
 await page.getByRole('heading',{name:'告警详情',exact:true}).waitFor();assert.equal(await page.getByLabel('复核原因').inputValue(),'刷新后保留的复核草稿');
 await page.getByRole('button',{name:/^已保存分析 partial/}).click();await settled();assert.equal(await page.evaluate(()=>window.__injected),undefined);assert.equal(await page.locator('.detail img').count(),0);
 // Browser-only fault fixture: a newer alert response followed by failed graph
 // loading must still invalidate the saved analysis and its exported metadata.
 const staleFixtureAlert=(await (await page.request.get('/api/v1/alerts?space='+process.env.E2E_SPACE)).json()).items[0];
 const staleFixtureDetail=await (await page.request.get('/api/v1/alerts/'+staleFixtureAlert.id)).json();
 const staleFixtureAnalysis=await (await page.request.get('/api/v1/analyses/'+staleFixtureDetail.analyses.find(a=>a.status==='partial').id)).json();
 const simulatedEvidenceVersion=Number(staleFixtureDetail.evidence_version)+1;
 const changedAlertPattern='**/api/v1/alerts/'+staleFixtureAlert.id;
 const failedGraphPattern='**/api/v1/incidents/'+staleFixtureDetail.incident_id+'/graph?**';
 let alteredAlertResponses=0,failedGraphResponses=0;
 const changedAlertRoute=async route=>{alteredAlertResponses++;await route.fulfill({status:200,contentType:'application/json',body:JSON.stringify({...staleFixtureDetail,evidence_version:simulatedEvidenceVersion})});};
 const failedGraphRoute=async route=>{failedGraphResponses++;await route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({detail:'browser_graph_failure_fixture'})});};
 await page.route(changedAlertPattern,changedAlertRoute);await page.route(failedGraphPattern,failedGraphRoute);
 try{
  await page.getByRole('button',{name:'刷新',exact:true}).click();await settled();await page.getByTestId('stale-analysis').waitFor();
  assert.equal(alteredAlertResponses,1);assert.equal(failedGraphResponses,1);
  const fixtureDownloadPromise=page.waitForEvent('download');await page.getByRole('button',{name:'导出证据报告',exact:true}).click();
  const fixtureDownload=await fixtureDownloadPromise,fixtureExport=JSON.parse(await fs.readFile(await fixtureDownload.path(),'utf8'));
  assert.equal(fixtureExport.analysis.evidence_current,false);assert.equal(fixtureExport.analysis.current_evidence_version,simulatedEvidenceVersion);
  assert.equal(fixtureExport.analysis.snapshot_evidence_version,staleFixtureAnalysis.snapshot_evidence_version);assert.equal(fixtureExport.alert.review_version,staleFixtureDetail.review_version);
  await fs.writeFile(path.join(out,'browser-fixture-stale-export.json'),JSON.stringify({mode:'fixture',injected_responses:{alert_evidence_version:simulatedEvidenceVersion,graph_http_status:503},database_mutated:false,export:fixtureExport},null,2));
 }finally{await page.unroute(changedAlertPattern,changedAlertRoute);await page.unroute(failedGraphPattern,failedGraphRoute);}
 await page.getByRole('button',{name:'刷新',exact:true}).click();await settled();await page.getByTestId('stale-analysis').waitFor({state:'hidden'});
 await page.getByRole('button',{name:'展开已观测关系',exact:true}).click();await settled();await page.locator('.relation-list summary').click();await page.getByRole('button',{name:/^关系 /}).first().click();await page.getByRole('dialog').locator('pre').waitFor();assert.match(await page.getByRole('dialog').locator('pre').innerText(),/"event_id"/);await page.getByRole('button',{name:'关闭',exact:true}).click();
 await page.getByRole('button',{name:'发起分析',exact:true}).click();await page.getByRole('button',{name:'取消分析',exact:true}).click();await page.getByRole('button',{name:'取消分析',exact:true}).waitFor({state:'hidden'});
 await page.getByLabel('复核结论').selectOption('confirmed');await page.getByLabel('复核原因').fill('浏览器验收：按原始事件复核，合成来源保持明确。');await page.getByRole('button',{name:'保存复核',exact:true}).click();await page.getByRole('status').waitFor();
 await page.evaluate(()=>window.scrollTo(0,0));await screenshot('alert-detail');
 await page.getByRole('button',{name:'返回列表',exact:true}).click();assert.match(await page.locator('tbody').innerText(),/confirmed/);
 // Overview ignores a previously submitted alert filter.
 await page.getByLabel('处置状态',{exact:true}).selectOption('new');await page.getByRole('button',{name:'筛选',exact:true}).click();await page.getByTestId('empty-state').waitFor();
 const overviewRequest=page.waitForRequest(r=>r.url().includes('/api/v1/alerts?'));
 await page.getByRole('button',{name:'总览',exact:true}).click();const overviewUrl=new URL((await overviewRequest).url());assert.equal(overviewUrl.searchParams.has('status'),false);assert.equal(overviewUrl.searchParams.has('category'),false);await settled();
 await page.getByRole('button',{name:'告警中心',exact:true}).click();await settled();await page.getByRole('button',{name:'清空筛选',exact:true}).click();await page.getByRole('button',{name:'查看证据',exact:true}).first().waitFor();
 await page.setViewportSize({width:390,height:844});await screenshot('mobile-alerts');await assertViewportFits('mobile alerts');
 await page.getByRole('button',{name:'查看证据',exact:true}).first().click();await settled();await screenshot('mobile-detail');await assertViewportFits('mobile detail');
 await page.getByRole('button',{name:'事件检索',exact:true}).click();await page.getByRole('button',{name:'原始事件',exact:true}).first().waitFor();await screenshot('mobile-events');await assertViewportFits('mobile events');
 await page.setViewportSize({width:1440,height:1000});await page.reload();await replaySpace();await page.getByRole('button',{name:'查看证据',exact:true}).first().click();assert.match(await page.locator('.detail').innerText(),/confirmed/);await page.getByRole('button',{name:/^已保存分析 cancelled/}).click();assert.match(await page.locator('.detail').innerText(),/cancelled/);
 await page.getByRole('button',{name:'规则管理',exact:true}).click();await screenshot('rules');assert.equal(await page.getByRole('button',{name:'启用',exact:true}).count(),0);await page.getByRole('button',{name:'退出登录',exact:true}).click();
 await login('viewer');await replaySpace();await page.getByRole('button',{name:'查看证据',exact:true}).first().click();assert.equal(await page.getByRole('button',{name:'发起分析',exact:true}).count(),0);assert.equal(await page.getByRole('button',{name:'保存复核',exact:true}).count(),0);
 const alertResponse=await page.request.get('/api/v1/alerts?space='+process.env.E2E_SPACE);const alert=(await alertResponse.json()).items[0];const denied=await page.request.post('/api/v1/alerts/'+alert.id+'/feedback',{data:{status:'archived',reason:'viewer attempt',version:2}});assert.equal(denied.status(),403);
 await page.getByRole('button',{name:'退出登录',exact:true}).click();await login('admin');await page.getByRole('button',{name:'规则管理',exact:true}).click();await page.getByRole('button',{name:'编辑候选',exact:true}).first().click();await page.getByRole('button',{name:'创建候选',exact:true}).click();await page.getByRole('button',{name:'启用',exact:true}).waitFor();assert.equal(await page.getByRole('button',{name:'启用',exact:true}).isDisabled(),true);
 const candidates=await page.request.get('/api/v1/rules');const candidate=(await candidates.json()).items.find(r=>!r.active);const gate=await page.request.post('/api/v1/rule-versions/'+candidate.id+'/activate',{data:{reason:'without regression'}});assert.equal(gate.status(),409);
 await replaySpace();await page.getByRole('button',{name:'检测队列',exact:true}).click();const task=page.locator('tr').filter({hasText:'browser-blocked-fixture'});await task.waitFor();assert.equal(await task.getByRole('button',{name:'重新排队',exact:true}).isDisabled(),true);await page.getByLabel('检测重试理由').fill('浏览器fixture：已核对失败原因，保持原始证据');await task.getByRole('button',{name:'重新排队',exact:true}).click();await page.getByRole('status').waitFor();assert.match(await task.innerText(),/queued/);assert.equal(await task.getByRole('button',{name:'重新排队',exact:true}).count(),0);
 await page.getByRole('button',{name:'退出登录',exact:true}).click();await login('viewer');assert.equal(await page.getByRole('button',{name:'检测队列',exact:true}).count(),0);assert.equal(await page.getByRole('heading',{name:'总览',exact:true}).count(),1);
 // Historical evidence remains accessible, with old analyses clearly marked.
 await page.getByLabel('数据空间',{exact:true}).fill(process.env.E2E_CORRECTION_SPACE);await page.getByLabel('数据空间',{exact:true}).press('Tab');
 await page.getByRole('button',{name:'告警中心',exact:true}).click();await page.getByLabel('证据有效性').selectOption('invalidated');await page.getByRole('button',{name:'筛选',exact:true}).click();
 await page.getByRole('button',{name:'查看证据',exact:true}).first().click();await page.getByTestId('invalidated-alert').waitFor();
 await page.getByRole('button',{name:/^已保存分析 queued/}).click();await page.getByTestId('stale-analysis').waitFor();
 // A delayed old list must not replace the new page after navigation.
 let releaseList,beginList,finishList;
 const listHeld=new Promise(resolve=>beginList=resolve),listReleased=new Promise(resolve=>releaseList=resolve),listFinished=new Promise(resolve=>finishList=resolve);
 let held=false;
 const listRoute=async route=>{if(held){await route.continue();return;}held=true;const response=await route.fetch();beginList();await listReleased;await route.fulfill({response});finishList();};
 await page.route('**/api/v1/alerts?**',listRoute);
 await page.getByRole('button',{name:'返回列表',exact:true}).click();await page.getByRole('button',{name:'刷新',exact:true}).click();await listHeld;
 await page.getByRole('button',{name:'主机',exact:true}).click();await page.getByRole('heading',{name:'主机',exact:true}).waitFor();releaseList();await listFinished;
 await page.waitForTimeout(100);assert.equal(await page.locator('.host-grid article').count(),0);await page.unroute('**/api/v1/alerts?**',listRoute);
 // Hold a one-time credential across logout and a new session. Its response
 // may complete, but it must never repopulate the new session's host panel.
 await page.getByRole('button',{name:'退出登录',exact:true}).click();await login('admin',false);await page.getByRole('button',{name:'主机',exact:true}).click();
 let releaseCredential,beginCredential,finishCredential;
 const credentialHeld=new Promise(resolve=>beginCredential=resolve),credentialReleased=new Promise(resolve=>releaseCredential=resolve),credentialFinished=new Promise(resolve=>finishCredential=resolve);
 const credentialRoute=async route=>{const response=await route.fetch();beginCredential();await credentialReleased;await route.fulfill({response});finishCredential();};
 await page.route('**/api/v1/admin/hosts',credentialRoute);await page.getByLabel('主机名称').fill('delayed credential fixture');await page.getByRole('button',{name:'注册主机',exact:true}).click();await credentialHeld;
 await page.getByRole('button',{name:'退出登录',exact:true}).click();await login('admin',false);await page.getByRole('button',{name:'主机',exact:true}).click();releaseCredential();await credentialFinished;
 await page.waitForTimeout(100);assert.equal(await page.getByRole('button',{name:'已保存并隐藏',exact:true}).count(),0);await page.unroute('**/api/v1/admin/hosts',credentialRoute);
 // Analysis A finishing after selection B cannot enter B's panel or export.
 await page.getByLabel('数据空间',{exact:true}).fill(process.env.E2E_RACE_SPACE);await page.getByLabel('数据空间',{exact:true}).press('Tab');await page.getByRole('button',{name:'告警中心',exact:true}).click();
 const raceResponse=await page.request.get('/api/v1/alerts?space='+process.env.E2E_RACE_SPACE);const raceAlerts=(await raceResponse.json()).items;assert.equal(raceAlerts.length,2);
 await page.getByRole('button',{name:'查看证据',exact:true}).first().click();await settled();
 // A second client changes review state while this browser has an unsaved draft.
 // Use only the race fixture: the main persistence fixture stays at version 2.
 const reviewBefore=await (await page.request.get('/api/v1/alerts/'+raceAlerts[0].id)).json();
 await page.getByLabel('复核原因').fill('当前浏览器尚未提交的复核草稿');
 const competingReview=await page.request.post('/api/v1/alerts/'+raceAlerts[0].id+'/feedback',{data:{status:'false_positive',reason:'独立客户端提交：并发复核fixture',version:reviewBefore.review_version}});
 assert.equal(competingReview.status(),200);
 await page.getByRole('button',{name:'刷新',exact:true}).click();await settled();await page.getByTestId('review-conflict').waitFor();
 assert.equal(await page.getByLabel('复核原因').inputValue(),'当前浏览器尚未提交的复核草稿');assert.equal(await page.getByRole('button',{name:'保存复核',exact:true}).isDisabled(),true);await screenshot('review-conflict');
 await page.getByRole('button',{name:'采用最新状态并清空草稿',exact:true}).click();await page.getByTestId('review-conflict').waitFor({state:'hidden'});
 assert.equal(await page.getByLabel('复核原因').inputValue(),'');assert.equal(await page.getByLabel('复核结论').inputValue(),'false_positive');
 await page.getByLabel('复核原因').fill('确认已采用最新复核版本');assert.equal(await page.getByRole('button',{name:'保存复核',exact:true}).isDisabled(),false);await page.getByLabel('复核原因').fill('');
 let releaseAnalysis,beginAnalysis,finishAnalysis;
 const analysisHeld=new Promise(resolve=>beginAnalysis=resolve),analysisReleased=new Promise(resolve=>releaseAnalysis=resolve),analysisFinished=new Promise(resolve=>finishAnalysis=resolve);
 const analysisRoute=async route=>{const response=await route.fetch();beginAnalysis();await analysisReleased;await route.fulfill({response});finishAnalysis();};
 await page.route('**/api/v1/analyses/*',analysisRoute);await page.getByRole('button',{name:'发起分析',exact:true}).click();await analysisHeld;
 await page.getByRole('button',{name:'返回列表',exact:true}).click();await page.getByRole('button',{name:'查看证据',exact:true}).nth(1).click();await page.getByRole('button',{name:'导出证据报告',exact:true}).waitFor();
 releaseAnalysis();await analysisFinished;await page.waitForTimeout(100);assert.equal(await page.getByRole('button',{name:'刷新分析',exact:true}).count(),0);await page.unroute('**/api/v1/analyses/*',analysisRoute);
 const downloadPromise=page.waitForEvent('download');await page.getByRole('button',{name:'导出证据报告',exact:true}).click();const download=await downloadPromise;const exported=JSON.parse(await fs.readFile(await download.path(),'utf8'));
 assert.equal(exported.alert.id,raceAlerts[1].id);assert.equal(exported.analysis,null);await fs.writeFile(path.join(out,'fenced-export.json'),JSON.stringify(exported,null,2));
 assert.deepEqual(failures,[]);await fs.writeFile(path.join(out,'browser-assertions.json'),JSON.stringify({login_roles:3,evidence_click:true,analysis_cancel:true,persisted_review:true,viewer_denied:403,rule_regression_gate:409,detector_admin_retry:true,role_switch_resets_admin_page:true,invalidated_history:true,stale_snapshot_warning:true,stale_analysis_on_graph_failure:true,late_list_fenced:true,late_credential_fenced:true,late_analysis_fenced:true,export_alert_analysis_consistent:true,filter_enter_submit:true,filter_reset:true,empty_state:true,raw_escape_focus_restore:true,detail_refresh_preserves_draft:true,concurrent_review_conflict:true,explicit_review_rebase:true,review_list_sync:true,overview_filter_isolation:true,overview_triage_shortcut:true,overview_recent_detail:true,mobile_navigation:true,mobile_no_page_overflow:true,page_errors:failures},null,2));
 console.log('Browser/API persistence and permission assertions passed');
}catch(e){await page.screenshot({path:path.join(out,'browser-failure.png'),fullPage:true});throw e;}finally{await browser.close();}
