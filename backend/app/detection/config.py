import json
from pathlib import Path
from fastapi import HTTPException
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[3]
DEFAULT = json.loads((ROOT / "rules/default.v1.json").read_text())


def validate_config(config):
    profile={"type":"object","properties":{"service":{"type":"string","minLength":1,"maxLength":128},"exe":{"type":"string","minLength":1,"maxLength":4096},"uid":{"type":"integer","minimum":0,"maximum":4294967295}},"required":["service","exe","uid"],"additionalProperties":False}
    allow_properties={key:({"type":"array","maxItems":20,"items":{"type":"string","maxLength":4096}} if key=="argv_prefix" else {"type":"integer","minimum":0,"maximum":4294967295} if key=="uid" else {"type":["integer","null"],"minimum":1,"maximum":65535} if key=="dst_port" else {"type":["string","null"],"maxLength":4096}) for key in DEFAULT["allowlists"][0]}
    shape={"type":"object","properties":{"windows":{"type":"object"},"web_services":{"type":"array","maxItems":100,"items":profile},"allowlists":{"type":"array","maxItems":100,"items":{"type":"object","properties":allow_properties,"required":list(allow_properties),"additionalProperties":False}}},"required":["windows","web_services","allowlists"]}
    if list(Draft202012Validator(shape).iter_errors(config)):raise HTTPException(422,"rule_config_shape_invalid")
    # Concrete allowlists are fixed-shape; free expressions cannot enter runtime.
    if not isinstance(config, dict) or set(config) != set(DEFAULT):
        raise HTTPException(422, "rule_config_fields_invalid")
    if set(config["windows"]) != set(DEFAULT["windows"]):
        raise HTTPException(422, "rule_windows_invalid")
    for value in config["windows"].values():
        if type(value) is not int or not 1 <= value <= 600:
            raise HTTPException(422, "rule_window_invalid")
    for name, low, high in [("max_ancestry_depth", 0, 4), ("normal_lateness_seconds", 0, 10), ("correction_seconds", 30, 600)]:
        if type(config[name]) is not int or not low <= config[name] <= high:
            raise HTTPException(422, "rule_bounds_invalid")
    for key in ["sensitive_paths", "sensitive_objects", "public_roots", "shells", "interpreters"]:
        if not isinstance(config[key], list) or len(config[key]) > 100 or any(not isinstance(x, str) or len(x) > 4096 for x in config[key]):
            raise HTTPException(422, "rule_list_invalid")
    if not isinstance(config["web_services"], list) or len(config["web_services"]) > 100:
        raise HTTPException(422, "service_profiles_invalid")
    for profile in config["web_services"]:
        if set(profile) != {"service", "exe", "uid"} or not isinstance(profile["service"], str) or not isinstance(profile["exe"], str) or type(profile["uid"]) is not int:
            raise HTTPException(422, "service_profile_invalid")
    if not isinstance(config["allowlists"], list) or len(config["allowlists"]) > 100:
        raise HTTPException(422, "allowlists_invalid")
    fields = set(DEFAULT["allowlists"][0])
    for item in config["allowlists"]:
        if set(item) != fields or item["category"] not in config["windows"] or not item["service"] or type(item["uid"]) is not int or not isinstance(item["argv_prefix"], list):
            raise HTTPException(422, "allowlist_binding_invalid")
    for key in ["version", "algorithm_version", "service_profile_version", "allowlist_version"]:
        if not isinstance(config[key], str) or not 1 <= len(config[key]) <= 64:
            raise HTTPException(422, "rule_version_invalid")
    return config
