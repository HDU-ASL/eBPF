export const navIcons:Record<string,string>={'总览':'grid','主机':'server','事件检索':'search','告警中心':'alert','规则管理':'sliders','回放':'play','检测队列':'queue'};
export const pageDescriptions:Record<string,string>={
 '总览':'从待复核告警开始，沿原始事件核对行为证据。',
 '主机':'通过 SSH 连接远程主机，分别查看终端会话与 Agent 上报状态。',
 '事件检索':'按对象身份和操作结果，定位具体的原始记录。',
 '告警中心':'先核对命中条件与证据缺口，再形成复核结论。',
 '规则管理':'候选版本通过固定样例回归后，才可启用。',
 '回放':'使用已登记的数据集，在独立空间复现检测过程。',
 '检测队列':'查看失败原因，处理问题后再恢复检测任务。'
};
export function tone(value:string){
 if(['high','critical','confirmed','failed','blocked','denied'].includes(value))return 'tone-danger';
 if(['new','medium','pending','partial','retry_wait','candidate','running'].includes(value))return 'tone-warning';
 if(['succeeded','complete','completed','pass','online','active'].includes(value))return 'tone-success';
 return 'tone-neutral';
}
export function roleLabel(value:string){return ({admin:'管理员',analyst:'分析员',viewer:'只读用户'} as Record<string,string>)[value]||value;}
export function evidenceLabel(value:string){return ({candidate:'候选证据',strong:'较强证据',strong_evidence:'较强证据',weak:'弱证据'} as Record<string,string>)[value]||value;}
export function severityLabel(value:string){return ({critical:'严重风险',high:'高风险',medium:'中风险',low:'低风险',info:'提示'} as Record<string,string>)[value]||value;}

// Presentation labels preserve the detector's evidence boundaries. Keep the
// source codes available beside these labels; unknown codes pass through.
const conditionLabels:Record<string,string>={
 sensitive_target:'访问目标属于配置的敏感文件范围',
 unexpected_subject:'访问主体未匹配规则的允许条件',
 read_confirmed:'已观测到正字节的文件内容读取',
 opened:'文件已打开，尚未确认内容读取',
 denied:'访问被拒绝或操作失败',
 attempted:'仅观测到文件访问尝试',
 content_read_unobserved:'尚未观测到文件内容读取',
 lifecycle_unconfirmed:'文件对象的生命周期尚未确认',
 file_identity_incomplete:'文件对象身份信息不完整',
 subject_credentials_unobserved:'访问主体的用户或有效用户身份缺失',
 image_identity_unobserved:'访问时的进程映像身份尚未观测到',
 shell_executed:'已观测到 Shell 程序执行',
 active_tcp_established:'已观测到有发起方归属的 TCP 外连建立',
 entity_relationship:'进程对象之间存在规则支持的关联',
 FD_LINK_UNAVAILABLE:'缺少文件描述符关联证据',
 command_exchange_unobserved:'尚未观测到远程命令交互',
 same_observation_key:'写入与执行指向同一文件对象观测标识',
 write_before_execute:'已观测到文件写入先于执行',
 task_bound_outbound:'外连与执行处于同一关联上下文',
 risk_context:'符合规则配置的风险上下文',
 interpreter_object_read:'解释器读取了参数指定的文件对象',
 observed_executable_object:'已观测到实际执行的文件对象',
 network_content_origin_unproven:'尚不能证明文件内容来自该网络连接',
 actual_worker_identity:'已核对实际应用工作进程的身份',
 new_spawned_branch:'已观测到应用进程派生的新分支',
 unexpected_command:'执行命令未匹配规则的允许条件',
 HTTP_ENTRY_UNOBSERVED:'缺少具体 HTTP 请求入口的归因证据',
 persistent_webshell_unproven:'尚不能证明存在持久化 WebShell',
 // The detector also carries these Agent capture-quality flags into gaps.
 truncated:'部分采集内容已截断',
 path_unknown:'文件路径尚未确定',
 identity_uncertain:'对象身份存在不确定性',
 owner_unknown:'网络连接的所属进程尚未确定',
 object_unknown:'操作对象尚未确定',
 exec_evidence_gap:'进程执行证据存在缺口'
};
export function conditionLabel(code:string){return Object.hasOwn(conditionLabels,code)?conditionLabels[code]:code;}

const actionLabels:Record<string,string>={
 spawn:'创建子进程',
 exec:'执行程序',
 exec_failed:'程序执行失败',
 open:'打开文件操作',
 read:'读取文件内容',
 write:'写入文件内容',
 connect:'网络连接活动',
 exit:'进程退出'
};
export function actionLabel(action:string){return Object.hasOwn(actionLabels,action)?actionLabels[action]:action;}
export function providerLabel(mode:string){
 if(['fake','fixture','simulated'].includes(mode))return '模拟验证';
 if(mode==='unconfigured')return '未配置';
 return mode;
}
