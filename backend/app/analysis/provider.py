import copy
import json
import os
from urllib.parse import urlparse
import httpx
from backend.app.analysis.tools import SCHEMAS
from backend.app.analysis.validator import SCHEMA


class ProviderError(Exception):
    def __init__(self,code,retryable=False):
        self.code,self.retryable=code,retryable
        super().__init__(code)


def strict_tools():
    tools=[]
    for name,source in SCHEMAS.items():
        parameters=copy.deepcopy(source)
        for key,value in list(parameters["properties"].items()):
            if key not in parameters["required"]:parameters["properties"][key]={"anyOf":[value,{"type":"null"}]}
        parameters["required"]=list(parameters["properties"])
        tools.append({"type":"function","function":{"name":name,"description":"Read only evidence within the bound snapshot: "+name,"strict":True,"parameters":parameters}})
    return tools


class RealProvider:
    mode="real"
    def __init__(self,config):
        self.config=config
        url=urlparse(config["provider_url"])
        if not url.hostname or url.username or url.password or url.query or url.fragment or (url.scheme!="https" and url.hostname not in ["127.0.0.1","localhost","::1"]):raise ProviderError("provider_url_invalid")
        if not os.getenv("MODEL_API_KEY"):raise ProviderError("provider_unconfigured")

    def request(self,messages,max_output,remaining,first=False):
        body={"model":self.config["model"],"messages":messages,"tools":strict_tools(),"tool_choice":"required" if first else "auto","parallel_tool_calls":False,"temperature":self.config["temperature"],"max_completion_tokens":max_output,"response_format":{"type":"json_schema","json_schema":{"name":"analysis_v1","strict":True,"schema":{k:v for k,v in SCHEMA.items() if k!="$schema"}}},"stream":False}
        try:
            with httpx.Client(timeout=max(0.1,min(15,remaining)),follow_redirects=False) as client:
                with client.stream("POST",self.config["provider_url"].rstrip("/")+"/chat/completions",headers={"Authorization":"Bearer "+os.environ["MODEL_API_KEY"]},json=body) as response:
                    if response.status_code==429:raise ProviderError("provider_429",True)
                    if response.status_code>=500:raise ProviderError("provider_5xx",True)
                    if response.status_code!=200:raise ProviderError("provider_http_"+str(response.status_code))
                    chunks=[];size=0
                    for chunk in response.iter_bytes():
                        size+=len(chunk)
                        if size>262144:raise ProviderError("provider_response_too_large")
                        chunks.append(chunk)
                    value=json.loads(b"".join(chunks));message=value["choices"][0]["message"]
                if message.get("refusal"):raise ProviderError("provider_refusal")
                return {"message":message,"usage":value.get("usage",{}),"provider_mode":"real"}
        except (httpx.TimeoutException,httpx.NetworkError) as e:raise ProviderError("provider_network_timeout",True) from e
        except (KeyError,ValueError,TypeError) as e:raise ProviderError("provider_response_invalid") from e


class FakeProvider:
    """Only explicitly passed by fixture tests; never selected by production configuration."""
    mode="fake"
    def __init__(self,error=None):self.error=error
    def request(self,messages,max_output,remaining,first=False):
        if self.error:raise ProviderError(self.error,self.error=="provider_429")
        if first:return {"message":{"role":"assistant","content":None,"tool_calls":[{"id":"fake-call-1","type":"function","function":{"name":"get_alert","arguments":"{}"}}]},"usage":{"prompt_tokens":100,"completion_tokens":20},"provider_mode":"fake"}
        tool=json.loads(next(m["content"] for m in reversed(messages) if m["role"]=="tool"))
        facts=sorted(tool["facts"],key=lambda f:int(f["event_time_mono_ns"]))
        result={"summary":"模拟提供商按已返回事实生成的工程测试结果。","facts":[{"fact_id":f["fact_id"]} for f in facts],"timeline_fact_ids":[f["fact_id"] for f in facts],"observed_edge_ids":tool["returned_edge_ids"],"hypotheses":[],"evidence_gaps":[{"code":"FIXTURE_PROVIDER","description":"本结果仅为模拟格式验证，未调用真实模型。"}],"technique_mappings":[],"recommended_checks":["复核原始事件"],"analysis_status":"partial"}
        return {"message":{"role":"assistant","content":json.dumps(result,ensure_ascii=False)},"usage":{"prompt_tokens":200,"completion_tokens":100},"provider_mode":"fake"}
