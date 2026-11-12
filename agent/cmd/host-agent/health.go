package main

import (
	"encoding/json"
	"errors"
	"hostsec/agent/internal/spool"
)

func heartbeatPayload(m spool.Metrics) ([]byte, error) {
	intervals := m.Missing
	m.Missing = nil
	encoded, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	counters := map[string]json.RawMessage{}
	if err := json.Unmarshal(encoded, &counters); err != nil {
		return nil, err
	}
	delete(counters, "missing_intervals")
	total := len(intervals)
	for {
		counters["health_interval_details_omitted"], _ = json.Marshal(total - len(intervals))
		visible := intervals
		if len(visible) == 0 && total > 0 {
			visible = []map[string]interface{}{{"reason": "health_interval_details_omitted", "omitted_count": total}}
		}
		body, err := json.Marshal(map[string]interface{}{"mode": "live", "agent_version": version, "capabilities": []string{"process", "sync-vfs", "active-ipv4-tcp", "lifecycle-unconfirmed", "collector-self-excluded"}, "counters": counters, "missing_intervals": visible})
		if err != nil {
			return nil, err
		}
		// Leave room for the API's whitespace-normalized JSON size check.
		if len(body) <= 12*1024 {
			return body, nil
		}
		if len(intervals) == 0 {
			return nil, errors.New("health counters exceed response limit")
		}
		intervals = intervals[1:]
	}
}
