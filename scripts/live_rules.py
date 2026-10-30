"""Journal temporary live-rule changes and restore only versions this run owns."""
import argparse
import json
import os
import re
import ssl
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.archive_safety import reject_output_links

RULE_IDS = {"DET-RS-01", "DET-SF-01", "DET-DX-01", "DET-WX-01"}


class LiveRuleSession:
    def __init__(self, client, checkpoint):
        self.client = client
        self.path = Path(checkpoint)
        self.original_rules = []
        self.data = {"version": 1, "status": "pending", "previous": [], "temporary": [], "rules": [], "recovery": "Run python scripts/run.py live-rule-recovery --checkpoint <this file>, with LIVE_ADMIN_TOKEN and SSL_CERT_FILE from a protected environment. Only restore when the active version is still a recorded temporary ID; preserve newer operator changes."}

    def save(self):
        temporary = self.path.with_suffix(self.path.suffix + ".tmp")
        reject_output_links(self.path)
        reject_output_links(temporary)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with temporary.open("w", encoding="utf-8") as stream:
                json.dump(self.data, stream, ensure_ascii=False, indent=2)
                stream.flush()
                os.fsync(stream.fileno())
            temporary.replace(self.path)
        finally:
            temporary.unlink(missing_ok=True)

    @classmethod
    def recover(cls, client, checkpoint, output=None):
        source = Path(checkpoint)
        reject_output_links(source)
        output = Path(output) if output is not None else source.with_name(source.stem + "-recovery-" + uuid.uuid4().hex + ".json")
        if output.resolve() == source.resolve():
            raise ValueError("recovery_must_preserve_original_checkpoint")
        session = cls(client, output)
        stored = json.loads(source.read_text(encoding="utf-8"))
        if not isinstance(stored, dict):
            raise ValueError("live_rule_checkpoint_invalid")
        rows = stored.get("rules")
        if stored.get("version") != 1 or not isinstance(rows, list) or len(rows) != 4:
            raise ValueError("live_rule_checkpoint_invalid")
        if {row.get("rule_id") for row in rows if isinstance(row, dict)} != RULE_IDS:
            raise ValueError("live_rule_checkpoint_scope_invalid")
        for row in rows:
            original, temporary = row.get("original_version_id"), row.get("temporary_version_ids")
            pattern = re.escape(row["rule_id"]) + r":[1-9][0-9]{0,9}"
            if not isinstance(temporary, list) or len(temporary) > 100 or any(not isinstance(value, str) or not re.fullmatch(pattern, value) for value in [original, *temporary]):
                raise ValueError("live_rule_checkpoint_version_id_invalid")
            session.data["rules"].append({"rule_id": row["rule_id"], "original_version_id": original, "temporary_version_ids": temporary, "phase": "recovery_pending"})
        session.data["previous"] = [row["original_version_id"] for row in session.data["rules"]]
        session.data["temporary"] = [version for row in session.data["rules"] for version in row["temporary_version_ids"]]
        session.data["source_checkpoint"] = str(source)
        return session

    def versions(self):
        items, cursor, seen = [], None, set()
        for _ in range(1000):
            params = {"limit": 100}
            if cursor:
                params["cursor"] = cursor
            response = self.client.get("/api/v1/rules", params=params)
            response.raise_for_status()
            page = response.json()
            # Only active versions are needed for control/recovery. Do not
            # retain every historical configuration while walking the cursor.
            items.extend(row for row in page["items"] if row["active"])
            cursor = page.get("next_cursor")
            if not cursor:
                return items
            if cursor in seen:
                raise RuntimeError("rule_pagination_did_not_advance")
            seen.add(cursor)
        raise RuntimeError("rule_version_inventory_capacity_exceeded")

    def begin(self):
        if self.path.exists():
            raise FileExistsError("live_rule_checkpoint_exists; preserve it for recovery")
        self.original_rules = [row for row in self.versions() if row["active"]]
        if len(self.original_rules) != 4 or {row["rule_id"] for row in self.original_rules} != RULE_IDS:
            raise RuntimeError("four_distinct_active_lab_rules_required")
        self.data["previous"] = [row["id"] for row in self.original_rules]
        self.data["rules"] = [{"rule_id": row["rule_id"], "original_version_id": row["id"], "temporary_version_ids": [], "phase": "prepared"} for row in self.original_rules]
        self.save()  # Durable before the first server-side candidate or activation.
        return self.original_rules

    def activate(self, original, config):
        row = next(row for row in self.data["rules"] if row["rule_id"] == original["rule_id"])
        row["configuration_version"] = config.get("version")
        row["phase"] = "candidate_creation_pending"
        self.save()
        response = self.client.post("/api/v1/rules/" + row["rule_id"] + "/versions", json=config)
        response.raise_for_status()
        candidate = response.json()["id"]
        row["temporary_version_ids"].append(candidate)
        self.data["temporary"].append(candidate)
        row["phase"] = "regression_pending"
        self.save()
        response = self.client.post("/api/v1/rule-versions/" + candidate + "/replays")
        response.raise_for_status()
        if response.json().get("status") != "pass":
            row["phase"] = "regression_failed"
            self.save()
            raise RuntimeError("temporary_rule_regression_failed")
        row.update(phase="activation_pending", expected_active_version_id=row["original_version_id"])
        self.save()
        try:
            response = self.client.post("/api/v1/rule-versions/" + candidate + "/activate", json={"reason": "isolated loopback live acceptance with recorded temporary scope", "expected_active_version_id": row["original_version_id"]})
            response.raise_for_status()
        except Exception as error:
            row.update(phase="activation_unconfirmed", error_type=type(error).__name__)
            self.save()
            raise
        row.update(phase="active", active_temporary_version_id=candidate)
        self.data["status"] = "active"
        self.save()
        return candidate

    def restore(self):
        if self.data["status"] == "restored":
            return self.data
        if not self.data["rules"]:
            return {"status": "restored", "changed": False}
        try:
            active = {}
            for version in self.versions():
                if version["active"]:
                    active.setdefault(version["rule_id"], []).append(version["id"])
        except Exception as error:
            self.data.update(status="blocked", restoration_error_type=type(error).__name__)
            self.save()
            return self.data
        for row in self.data["rules"]:
            current = active.get(row["rule_id"], [])
            if current == [row["original_version_id"]]:
                row["phase"] = "restored"
                self.save()
                continue
            if len(current) != 1 or current[0] not in row["temporary_version_ids"]:
                row.update(phase="operator_change_preserved", current_active_version_ids=current)
                self.save()
                continue
            expected = current[0]
            row.update(phase="restoration_pending", expected_active_version_id=expected)
            self.save()
            try:
                response = self.client.post("/api/v1/rule-versions/" + row["original_version_id"] + "/replays")
                response.raise_for_status()
                if response.json().get("status") != "pass":
                    raise RuntimeError("original_rule_regression_failed")
                response = self.client.post("/api/v1/rule-versions/" + row["original_version_id"] + "/activate", json={"reason": "restore pre-acceptance active version", "expected_active_version_id": expected})
                response.raise_for_status()
                row["phase"] = "restored"
            except Exception as error:
                row.update(phase="restoration_unconfirmed", error_type=type(error).__name__)
            self.save()
        self.data["status"] = "restored" if all(row["phase"] == "restored" for row in self.data["rules"]) else "blocked"
        self.save()
        return self.data


def main(arguments=None):
    parser = argparse.ArgumentParser(description="Recover journalled temporary lab rules with compare-and-swap protection")
    parser.add_argument("--checkpoint", required=True, type=Path)
    parser.add_argument("--api-url", default="https://localhost:8443")
    args = parser.parse_args(arguments)
    if not os.getenv("LIVE_ADMIN_TOKEN"):
        print(json.dumps({"status": "blocked", "code": "BLOCKED_LIVE_CONFIGURATION", "missing_variables": ["LIVE_ADMIN_TOKEN"]}))
        return 3
    try:
        import httpx
        from scripts.cloud_agent import validate_api_url
        endpoint = validate_api_url(args.api_url)
        if endpoint.hostname not in ["localhost", "127.0.0.1", "::1"]:
            raise ValueError("recovery_loopback_endpoint_required")
        # Build TLS trust explicitly so SSL_CERT_FILE remains honoured while
        # inherited HTTP proxy settings are excluded from the local endpoint.
        with httpx.Client(base_url=args.api_url, headers={"Authorization": "Bearer " + os.environ["LIVE_ADMIN_TOKEN"]}, verify=ssl.create_default_context(), timeout=30, follow_redirects=False, trust_env=False) as client:
            output = Path(os.getenv("EVIDENCE_DIR", ROOT / ".local/live-rule-recovery" / uuid.uuid4().hex)) / "rule-versions.json"
            session = LiveRuleSession.recover(client, args.checkpoint, output)
            result = session.restore()
    except Exception as error:
        print(json.dumps({"status": "fail", "code": "LIVE_RULE_RECOVERY_FAILED", "error_type": type(error).__name__}))
        return 1
    print(json.dumps({"status": result["status"], "checkpoint": str(session.path), "source_checkpoint": str(args.checkpoint), "rule_states": {row["rule_id"]: row["phase"] for row in result["rules"]}}))
    return 0 if result["status"] == "restored" else 3


if __name__ == "__main__":
    raise SystemExit(main())
