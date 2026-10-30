package transport

import (
	"encoding/json"
	"errors"
)

// The full immutable parent remains in quarantine. The audit has independent
// exact totals so shortening its bounded detail lists never hides rejected work.
func rejectionAudit(result delivery) ([]byte, error) {
	type report struct {
		delivery
		ConfirmedCount     int  `json:"confirmed_event_count"`
		RejectedBatchCount int  `json:"rejected_batch_count"`
		RejectedEventCount int  `json:"rejected_event_count"`
		Truncated          bool `json:"details_truncated"`
		OmittedConfirmed   int  `json:"omitted_confirmed_event_ids"`
		OmittedRejected    int  `json:"omitted_rejected_batches"`
	}
	r := report{delivery: result, ConfirmedCount: len(result.Confirmed), RejectedBatchCount: len(result.Rejected)}
	for _, rejected := range result.Rejected {
		r.RejectedEventCount += len(rejected.EventIDs)
	}
	for {
		data, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		if len(data) <= 65536 {
			return data, nil
		}
		r.Truncated = true
		if len(r.Confirmed) > 0 {
			r.Confirmed = r.Confirmed[:len(r.Confirmed)-1]
			r.OmittedConfirmed++
		} else if len(r.Rejected) > 0 {
			r.Rejected = r.Rejected[:len(r.Rejected)-1]
			r.OmittedRejected++
		} else {
			return nil, errors.New("rejection audit metadata exceeds bound")
		}
	}
}
