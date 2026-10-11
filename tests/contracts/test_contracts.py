import json
import pytest
from pathlib import Path
from backend.app.domain.contracts import Event, validate_batch
from tests.factory import Stream, batch

ROOT=Path(__file__).resolve().parents[2]
SAMPLES=json.loads((ROOT/"contracts/samples.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case",SAMPLES,ids=lambda c:c["name"])
def test_golden(case):
    try:
        event=Event.model_validate(case["event"])
        actual=True
        assert event.event_time_mono_ns==case["event"]["event_time_mono_ns"]
        assert event.capture_quality["truncated"]==case["event"]["capture_quality"]["truncated"]
    except (ValueError,TypeError):
        actual=False
    assert actual==case["valid"]


def test_batch_atomic_contract():
    s=Stream();s.exec()
    value=batch(s.events);validate_batch(value)
    value["events"].append(value["events"][0])
    with pytest.raises(Exception):validate_batch(value)


def test_embedded_schema_no_drift():
    assert (ROOT/"contracts/event.v1.schema.json").read_bytes()==(ROOT/"agent/internal/contract/event.v1.schema.json").read_bytes()
