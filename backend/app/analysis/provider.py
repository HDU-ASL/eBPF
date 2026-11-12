import copy
import asyncio
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from urllib.parse import urlparse
import httpx
from backend.app.analysis.tools import SCHEMAS
from backend.app.analysis.validator import SCHEMA
from backend.app.json_bounds import loads as load_json


class ProviderError(Exception):
    def __init__(self,code,retryable=False):
        self.code,self.retryable=code,retryable
        super().__init__(code)


class _ResolverExecutor(ThreadPoolExecutor):
    """At most two non-cancellable OS resolver calls, with no waiting queue."""
    def __init__(self):
        super().__init__(max_workers=2,thread_name_prefix="hostsec-model-dns")
        self.slots=threading.BoundedSemaphore(2)

    def submit(self,fn,/,*args,**kwargs):
        if not self.slots.acquire(blocking=False):raise ProviderError("provider_resolver_capacity_exceeded")
        try:future=super().submit(fn,*args,**kwargs)
        except BaseException:
            self.slots.release();raise
        future.add_done_callback(lambda completed:self.slots.release())
        return future


class _HTTPRunner:
    """Reuse a bounded resolver pool instead of waiting for it on every timeout.

    Cancelling asyncio DNS cannot interrupt the OS call. Its two worker slots
    remain occupied until those calls return; later requests fail explicitly.
    """
    def __init__(self):
        self.ready=threading.Event();self.loop=None
        self.executor=_ResolverExecutor()
        self.thread=threading.Thread(target=self._run,name="hostsec-model-http",daemon=True)
        self.thread.start()

    def _run(self):
        try:
            self.loop=asyncio.new_event_loop()
            asyncio.set_event_loop(self.loop)
            self.loop.set_default_executor(self.executor)
        finally:self.ready.set()
        self.loop.run_forever()

    def request(self,factory,deadline,cancel_event=None):
        if cancel_event and cancel_event.is_set():raise ProviderError("cancelled_or_lease_lost")
        remaining=deadline-time.monotonic()
        if remaining<=0 or not self.ready.wait(remaining):raise ProviderError("provider_deadline_exceeded")
        if not self.loop or not self.thread.is_alive():raise ProviderError("provider_http_runner_unavailable")
        remaining=deadline-time.monotonic()
        if remaining<=0:raise ProviderError("provider_deadline_exceeded")
        future=asyncio.run_coroutine_threadsafe(factory(remaining),self.loop)
        while True:
            if cancel_event and cancel_event.is_set():
                future.cancel();raise ProviderError("cancelled_or_lease_lost")
            remaining=deadline-time.monotonic()
            if remaining<=0:
                future.cancel();raise ProviderError("provider_deadline_exceeded")
            try:return future.result(timeout=min(.1,remaining))
            except FutureTimeout:continue


_RUNNER=None
_RUNNER_LOCK=threading.Lock()


def _http_runner():
    global _RUNNER
    with _RUNNER_LOCK:
        if _RUNNER is None:_RUNNER=_HTTPRunner()
        return _RUNNER


def strict_tools():
    tools=[]
    for name,source in SCHEMAS.items():
        parameters=copy.deepcopy(source)
        for key,value in list(parameters["properties"].items()):
            if key not in parameters["required"]:parameters["properties"][key]={"anyOf":[value,{"type":"null"}]}
        parameters["required"]=list(parameters["properties"])
        tools.append({"type":"function","function":{"name":name,"strict":True,"parameters":parameters}})
    return tools


def build_request(config,messages,max_output,first=False,final=False):
    """Build the wire request once for both transport and input accounting."""
    protocol=config.get("protocol","openai")
    if protocol not in ["openai","deepseek"]:raise ProviderError("provider_protocol_invalid")
    body={"model":config["model"],"messages":messages,"tool_choice":"required" if first else "auto","temperature":config["temperature"],"stream":False}
    if config.get("tool_context_version") in [1,2]:
        body["messages"]=[{"role":"system","content":"Tool shared-references-v1: same_action_as_fact_id inherits subject_id/action/object_id/result/version from that fact; same_relation_as_fact_id inherits the full relation from that fact. *_ids_ref names a returned ID array. IDs stay exact; these references do not create new evidence."},*messages]
    if config.get("tool_context_version")==2:
        body["messages"][0]["content"]+=" Use one tool at a time, get_alert first; extra same-round calls are deferred. Quality _shared values/indices expand the original array."
    if config.get("tool_context_version")==3:
        body["messages"]=[{"role":"system","content":"Refs: same_action_as_fact_id copies subject_id/action/object_id/result/version; same_relation_as_fact_id copies the identical relation from that fact. *_ids_ref names a returned ID array; quality_shared uses values/indices. One tool per turn, get_alert first. Facts are in backend mono/sequence/event ID/fact ID order; keep this order in timeline_fact_ids. Order is not causality."},*messages]
    if config.get("tool_context_version")==4:
        body["messages"]=[{"role":"system","content":"Wire v4: each fact keeps its exact fact_id; record=[source indices into returned_event_ids, mono_ns, value indices for subject_id/action/object_id/result/version in fact_field_values]. same_relation_as_fact_index points into facts and copies that full edge relation; exact edge_id stays. *_ids_ref copies its named array; quality_shared uses values/indices. Use one tool per turn, get_alert first. Keep facts order for timeline; display order is not causality."},*messages]
    schema={k:v for k,v in SCHEMA.items() if k!="$schema"}
    if protocol=="deepseek":
        # Stable endpoint: JSON mode is not server-side schema enforcement.
        # The worker still validates every tool argument and result citation.
        example={"summary":"","facts":[],"timeline_fact_ids":[],"observed_edge_ids":[],"hypotheses":[],"evidence_gaps":[],"technique_mappings":[],"recommended_checks":[],"analysis_status":"partial"}
        instruction="Final JSON Schema: "+json.dumps(schema,ensure_ascii=False,separators=(",",":"))+"\nShape only, not an answer; first query evidence tools: "+json.dumps(example,separators=(",",":"))
        body.update(messages=[{"role":"system","content":instruction},*body["messages"]],
                    tools=[{"type":"function","function":{"name":name,"parameters":copy.deepcopy(source)}} for name,source in SCHEMAS.items()],
                    max_tokens=max_output,response_format={"type":"json_object"},thinking={"type":"disabled"})
    else:
        body.update(tools=strict_tools(),parallel_tool_calls=False,max_completion_tokens=max_output,
                    response_format={"type":"json_schema","json_schema":{"name":"analysis_v1","strict":True,"schema":schema}})
    if final:
        if first:raise ProviderError("provider_final_before_evidence")
        body.pop("tools",None);body.pop("parallel_tool_calls",None)
        body["tool_choice"]="none"
        body["messages"]=[*body["messages"],{"role":"user","content":"Final JSON now: summary <=100 Chinese characters; at most 1 hypothesis, 2 gaps, 1 technique and 2 checks. Cite only served IDs; mark partial for missing evidence. No more tools."}]
    return body


def validate_message(message,max_calls):
    """Validate the provider envelope before any tool or audit is attempted."""
    if not isinstance(message,dict) or message.get("role")!="assistant" or (message.get("content") is not None and not isinstance(message["content"],str)):
        raise ProviderError("provider_response_invalid")
    calls=message.get("tool_calls")
    if calls is None:return
    if not isinstance(calls,list) or len(calls)>max_calls:raise ProviderError("provider_response_invalid")
    seen=set()
    for call in calls:
        if not isinstance(call,dict) or call.get("type")!="function" or not isinstance(call.get("id"),str) or not call["id"] or call["id"] in seen:
            raise ProviderError("provider_response_invalid")
        seen.add(call["id"])
        function=call.get("function")
        if not isinstance(function,dict) or not isinstance(function.get("name"),str) or not function["name"] or not isinstance(function.get("arguments"),str):
            raise ProviderError("provider_response_invalid")
        # Unknown string names remain valid wire messages. The snapshot tool
        # boundary denies and audits them without granting a new capability.


class RealProvider:
    mode="real"
    def __init__(self,config):
        self.config=config
        if config.get("protocol","openai") not in ["openai","deepseek"]:raise ProviderError("provider_protocol_invalid")
        url=urlparse(config["provider_url"])
        if not url.hostname or url.username or url.password or url.query or url.fragment or url.scheme not in ["https","http"] or (url.scheme!="https" and url.hostname not in ["127.0.0.1","localhost","::1"]):raise ProviderError("provider_url_invalid")
        if not os.getenv("MODEL_API_KEY"):raise ProviderError("provider_unconfigured")

    def request(self,messages,max_output,remaining,first=False,cancel_event=None,final=False):
        if remaining<=0:raise ProviderError("provider_deadline_exceeded")
        deadline=time.monotonic()+remaining
        body=build_request(self.config,messages,max_output,first,final)
        api_key=os.getenv("MODEL_API_KEY")
        if not api_key:raise ProviderError("provider_unconfigured")
        client_factory=httpx.AsyncClient
        return _http_runner().request(lambda left:self._request(body,left,client_factory,api_key),deadline,cancel_event)

    async def _request(self,body,remaining,client_factory,api_key):
        try:
            # httpx's operation timeouts restart for every read. The outer
            # timeout also bounds slow response headers and a trickling body.
            async with asyncio.timeout(remaining):
                async with client_factory(timeout=min(15,remaining),follow_redirects=False) as client:
                    async with client.stream("POST",self.config["provider_url"].rstrip("/")+"/chat/completions",headers={"Authorization":"Bearer "+api_key,"Accept-Encoding":"identity"},json=body) as response:
                        if response.status_code==429:raise ProviderError("provider_429",True)
                        if response.status_code>=500:raise ProviderError("provider_5xx",True)
                        if response.status_code!=200:raise ProviderError("provider_http_"+str(response.status_code))
                        # Refuse compression before decoding it, so a small
                        # compressed response cannot allocate an unbounded body.
                        if response.headers.get("content-encoding","identity").strip().lower()!="identity":raise ProviderError("provider_content_encoding_invalid")
                        chunks=[];size=0
                        async for chunk in response.aiter_raw():
                            size+=len(chunk)
                            if size>262144:raise ProviderError("provider_response_too_large")
                            chunks.append(chunk)
                        value=load_json(b"".join(chunks));message=value["choices"][0]["message"]
                    validate_message(message,self.config["limits"]["tools"])
                    if message.get("refusal"):raise ProviderError("provider_refusal")
                    usage=value.get("usage")
                    if usage is None:usage={}
                    if not isinstance(usage,dict) or any(v is not None and (type(v) is not int or v<0) for v in [usage.get("prompt_tokens"),usage.get("completion_tokens"),usage.get("total_tokens")]):raise ProviderError("provider_usage_invalid")
                    usage={k:v for k,v in usage.items() if k in ["prompt_tokens","completion_tokens","total_tokens"]}
                    reason=value["choices"][0].get("finish_reason")
                    if reason not in ["stop","length","tool_calls","content_filter","insufficient_system_resource","aborted"]:reason=None
                    return {"message":message,"usage":usage,"provider_mode":"real","finish_reason":reason}
        except TimeoutError as e:raise ProviderError("provider_deadline_exceeded") from e
        except httpx.TransportError as e:raise ProviderError("provider_network_timeout",True) from e
        except (KeyError,ValueError,TypeError,IndexError) as e:raise ProviderError("provider_response_invalid") from e


class FakeProvider:
    """Only explicitly passed by fixture tests; never selected by production configuration."""
    mode="fake"
    def __init__(self,error=None):self.error=error
    def request(self,messages,max_output,remaining,first=False,cancel_event=None,final=False):
        if cancel_event and cancel_event.is_set():raise ProviderError("cancelled_or_lease_lost")
        if self.error:raise ProviderError(self.error,self.error=="provider_429")
        if first:return {"message":{"role":"assistant","content":None,"tool_calls":[{"id":"fake-call-1","type":"function","function":{"name":"get_alert","arguments":"{}"}}]},"usage":{"prompt_tokens":100,"completion_tokens":20},"provider_mode":"fake"}
        from backend.app.analysis.tools import expand_response
        tool=expand_response(json.loads(next(m["content"] for m in reversed(messages) if m["role"]=="tool")))
        # Current projector facts each cite one raw event. Its stable ID ends
        # in the decimal receipt sequence; equal monotonic times still have a
        # deterministic display order, without claiming physical causality.
        facts=sorted(tool["facts"],key=lambda f:(min((int(f["event_time_mono_ns"]),int(eid.rsplit(":",1)[1]),eid) for eid in f["event_ids"]),f["fact_id"]))
        result={"summary":"模拟提供商按已返回事实生成的工程测试结果。","facts":[{"fact_id":f["fact_id"]} for f in facts],"timeline_fact_ids":[f["fact_id"] for f in facts],"observed_edge_ids":tool["returned_edge_ids"],"hypotheses":[],"evidence_gaps":[{"code":"FIXTURE_PROVIDER","description":"本结果仅为模拟格式验证，未调用真实模型。"}],"technique_mappings":[],"recommended_checks":["复核原始事件"],"analysis_status":"partial"}
        return {"message":{"role":"assistant","content":json.dumps(result,ensure_ascii=False)},"usage":{"prompt_tokens":200,"completion_tokens":100},"provider_mode":"fake"}
