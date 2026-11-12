"""Wait for the exact Agent process to finish kernel attach and reader setup."""
import json
import time
import uuid


class AgentReadyError(RuntimeError):
    def __init__(self, code, exit_code=None):
        self.code, self.exit_code = code, exit_code
        super().__init__(code)


def wait_for_agent_ready(process, path, host_id, timeout=60, poll_interval=0.05, *, clock=time.monotonic, sleep=time.sleep):
    started = clock()
    while clock() - started < timeout:
        exited = process.poll()
        if exited is not None:
            raise AgentReadyError("agent_exited_before_ready", exited)
        try:
            raw = path.read_text(encoding="utf-8")
            if len(raw) > 4096:
                raise AgentReadyError("agent_ready_marker_invalid")
            marker = json.loads(raw)
        except (FileNotFoundError, json.JSONDecodeError):
            # The exclusive file may be briefly visible while its one JSON
            # record is being written. Only a complete, valid marker releases
            # the independent action helper.
            marker = None
        if marker is not None:
            if not isinstance(marker, dict) or marker.get("status") != "ready" or marker.get("stage") != "probes_attached_ring_reader_open":
                raise AgentReadyError("agent_ready_marker_invalid")
            if type(marker.get("pid")) is not int or marker["pid"] != process.pid or marker.get("host_id") != host_id:
                raise AgentReadyError("agent_ready_identity_mismatch")
            try:
                epoch = marker["agent_epoch"]
                if not isinstance(epoch, str) or str(uuid.UUID(epoch)) != epoch:
                    raise ValueError()
            except (ValueError, KeyError):
                raise AgentReadyError("agent_ready_marker_invalid") from None
            exited = process.poll()
            if exited is not None:
                raise AgentReadyError("agent_exited_before_ready", exited)
            return {**marker, "wait_seconds": clock() - started}
        sleep(min(poll_interval, max(0, timeout - (clock() - started))))
    raise AgentReadyError("agent_ready_timeout")
