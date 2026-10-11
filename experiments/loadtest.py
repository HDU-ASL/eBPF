"""Measured local API/PostgreSQL workload, clearly separate from Linux sensor overhead."""
import json,math,os,secrets,statistics,sys,time,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
if any(arg!="PROFILE=baseline" for arg in sys.argv[1:]):raise SystemExit("only PROFILE=baseline is implemented")
from scripts.isolation import isolated_database
with isolated_database():
    from backend.app.db import Session
    from backend.app.domain.models import Host,HostCredential,EventRow,Alert
    from backend.app.security import digest
    from backend.app.api.main import app
    from backend.app.workers.detector import process_one
    from tests.factory import Stream,batch
    from fastapi.testclient import TestClient
    from sqlalchemy import select,func
    token=secrets.token_urlsafe(32)
    with Session.begin() as s:
        host=Host(name="measured fixture workload");s.add(host);s.flush();hid=host.id;s.add(HostCredential(id=digest(token),host_id=hid))
    client=TestClient(app,base_url="https://testserver");stream=Stream(host=hid)
    stream.exec(exe="/usr/bin/cat",when=1)
    for i in range(599):stream.io(when=1+(i+1)/200)
    # Wire records are marked live only for testing authenticated API validation.
    # Verification and source provenance below remain fixture, never sensor live.
    events=stream.events
    for e in events:e.update(data_space_id="live",data_origin="live",source_origin="live")
    api_ms=[];rule_ms=[];payload_bytes=0;started=time.perf_counter();cpu=time.process_time()
    for i in range(0,len(events),100):
        payload=batch(events[i:i+100],space="live",origin="live");payload_bytes+=len(json.dumps(payload).encode())
        begin=time.perf_counter();r=client.post("/api/v1/agent/events/batch",json=payload,headers={"Authorization":"Bearer "+token});api_ms.append((time.perf_counter()-begin)*1000);assert r.status_code==200
        begin=time.perf_counter();assert process_one();rule_ms.append((time.perf_counter()-begin)*1000)
    elapsed=time.perf_counter()-started;cpu_seconds=time.process_time()-cpu
    with Session() as s:rows=s.scalar(select(func.count()).select_from(EventRow));alerts=s.scalar(select(func.count()).select_from(Alert))
    rss=None
    if os.name=="nt":
        import ctypes
        from ctypes import wintypes
        class Memory(ctypes.Structure):_fields_=[("cb",wintypes.DWORD),("faults",wintypes.DWORD),("peak",ctypes.c_size_t),("working",ctypes.c_size_t),("qpeak",ctypes.c_size_t),("q",ctypes.c_size_t),("ppeak",ctypes.c_size_t),("p",ctypes.c_size_t),("usage",ctypes.c_size_t),("usagepeak",ctypes.c_size_t)]
        ctypes.windll.kernel32.GetCurrentProcess.restype=wintypes.HANDLE
        m=Memory();m.cb=ctypes.sizeof(m)
        ctypes.windll.psapi.GetProcessMemoryInfo.argtypes=[wintypes.HANDLE,ctypes.POINTER(Memory),wintypes.DWORD]
        if ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.windll.kernel32.GetCurrentProcess(),ctypes.byref(m),m.cb):rss=m.working
    else:
        import resource
        rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024
    percentile=lambda values,p:sorted(values)[min(len(values)-1,max(0,math.ceil(len(values)*p)-1))]
    result={"verification_mode":"fixture","source_origin":"synthetic","profile":"baseline-local-api","events":rows,"batch_count":6,"bytes":payload_bytes,"duration_seconds":elapsed,"throughput_events_per_second":rows/elapsed,"api_p50_ms":statistics.median(api_ms),"api_p95_ms":percentile(api_ms,.95),"rule_p50_ms":statistics.median(rule_ms),"rule_p95_ms":percentile(rule_ms,.95),"cpu_seconds":cpu_seconds,"one_process_cpu_percent":100*cpu_seconds/elapsed,"process_rss_bytes":rss,"rule_alerts":alerts,"api_durations_ms":api_ms,"detector_durations_ms":rule_ms,"Linux_no_agent":None,"Linux_capture_only":None,"Linux_capture_rules":None,"Agent_RSS":None,"kernel_loss":None,"sensor_overhead_target":"blocked: real Linux required","scope":"in-process TestClient + actual PostgreSQL; burst batches; not network HTTP or sustained capacity","partition_limit_events":10000}
    assert rows==600 and alerts>=1
out=Path(os.getenv("EVIDENCE_DIR",ROOT/".local"));(out/"loadtest.json").write_text(json.dumps(result,indent=2));print(json.dumps(result))
