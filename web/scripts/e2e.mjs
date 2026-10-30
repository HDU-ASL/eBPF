import {chromium} from 'playwright';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
const credentials=JSON.parse(process.env.E2E_CREDENTIALS),out=process.env.EVIDENCE_DIR;
const browser=await chromium.launch({headless:true,executablePath:process.env.E2E_BROWSER_EXECUTABLE});
const context=await browser.newContext({baseURL:'http://127.0.0.1:5173',viewport:{width:1440,height:1000}}),page=await context.newPage();
const failures=[];page.on('pageerror',e=>failures.push(String(e)));
async function login(role,navigate=true){if(navigate)await page.goto('http://127.0.0.1:5173');await page.getByLabel('用户名',{exact:true}).fill('e2e-'+role);await page.getByLabel('密码',{exact:true}).fill(credentials[role]);await page.getByRole('button',{name:'登录',exact:true}).click();await page.getByRole('button',{name:'总览',exact:true}).waitFor();}
async function replaySpace(){await page.getByLabel('数据空间',{exact:true}).fill(process.env.E2E_SPACE);await page.getByLabel('数据空间',{exact:true}).press('Tab');await page.getByRole('button',{name:'告警中心',exact:true}).click();await page.getByRole('button',{name:'查看证据',exact:true}).first().waitFor();}
try{
 await login('analyst');await page.screenshot({path:path.join(out,'overview.png'),fullPage:true});await replaySpace();
 await page.getByRole('button',{name:'查看证据',exact:true}).first().click();
 await page.getByRole('button',{name:/^已保存分析 partial/}).click();assert.equal(await page.evaluate(()=>window.__injected),undefined);assert.equal(await page.locator('.detail img').count(),0);await page.getByRole('button',{name:'展开已观测关系',exact:true}).click();await page.getByRole('button',{name:/^关系 /}).first().click();await page.getByRole('dialog').locator('pre').waitFor();assert.match(await page.getByRole('dialog').locator('pre').innerText(),/"event_id"/);await page.getByRole('button',{name:'关闭',exact:true}).click();
 await page.getByRole('button',{name:'发起分析',exact:true}).click();await page.getByRole('button',{name:'取消分析',exact:true}).click();await page.getByRole('button',{name:'取消分析',exact:true}).waitFor({state:'hidden'});
 await page.getByLabel('复核结论').selectOption('confirmed');await page.getByLabel('复核原因').fill('浏览器验收：按原始事件复核，合成来源保持明确。');await page.getByRole('button',{name:'保存复核',exact:true}).click();await page.getByRole('status').waitFor();
 await page.evaluate(()=>window.scrollTo(0,0));await page.screenshot({path:path.join(out,'alert-detail.png'),fullPage:true});await page.reload();await replaySpace();await page.getByRole('button',{name:'查看证据',exact:true}).first().click();assert.match(await page.locator('.detail').innerText(),/confirmed/);await page.getByRole('button',{name:/^已保存分析 cancelled/}).click();assert.match(await page.locator('.detail').innerText(),/cancelled/);
 await page.getByRole('button',{name:'规则管理',exact:true}).click();assert.equal(await page.getByRole('button',{name:'启用',exact:true}).count(),0);await page.getByRole('button',{name:'退出登录',exact:true}).click();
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
 await page.getByRole('button',{name:'查看证据',exact:true}).first().click();
 let releaseAnalysis,beginAnalysis,finishAnalysis;
 const analysisHeld=new Promise(resolve=>beginAnalysis=resolve),analysisReleased=new Promise(resolve=>releaseAnalysis=resolve),analysisFinished=new Promise(resolve=>finishAnalysis=resolve);
 const analysisRoute=async route=>{const response=await route.fetch();beginAnalysis();await analysisReleased;await route.fulfill({response});finishAnalysis();};
 await page.route('**/api/v1/analyses/*',analysisRoute);await page.getByRole('button',{name:'发起分析',exact:true}).click();await analysisHeld;
 await page.getByRole('button',{name:'返回列表',exact:true}).click();await page.getByRole('button',{name:'查看证据',exact:true}).nth(1).click();await page.getByRole('button',{name:'导出证据报告',exact:true}).waitFor();
 releaseAnalysis();await analysisFinished;await page.waitForTimeout(100);assert.equal(await page.getByRole('button',{name:'刷新分析',exact:true}).count(),0);await page.unroute('**/api/v1/analyses/*',analysisRoute);
 const downloadPromise=page.waitForEvent('download');await page.getByRole('button',{name:'导出证据报告',exact:true}).click();const download=await downloadPromise;const exported=JSON.parse(await fs.readFile(await download.path(),'utf8'));
 assert.equal(exported.alert.id,raceAlerts[1].id);assert.equal(exported.analysis,null);await fs.writeFile(path.join(out,'fenced-export.json'),JSON.stringify(exported,null,2));
 assert.deepEqual(failures,[]);await fs.writeFile(path.join(out,'browser-assertions.json'),JSON.stringify({login_roles:3,evidence_click:true,analysis_cancel:true,persisted_review:true,viewer_denied:403,rule_regression_gate:409,detector_admin_retry:true,role_switch_resets_admin_page:true,invalidated_history:true,stale_snapshot_warning:true,late_list_fenced:true,late_credential_fenced:true,late_analysis_fenced:true,export_alert_analysis_consistent:true,page_errors:failures},null,2));
 console.log('Browser/API persistence and permission assertions passed');
}catch(e){await page.screenshot({path:path.join(out,'browser-failure.png'),fullPage:true});throw e;}finally{await browser.close();}
