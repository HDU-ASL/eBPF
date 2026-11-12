package main

import (
	"encoding/json"
	"errors"
	"os"
)

// Called only after every concrete probe is attached and the ring reader has
// opened. O_EXCL preserves prior evidence; consumers also verify PID/host/epoch.
func writeReady(path, host, epoch string) error {
	if path == "" {
		return nil
	}
	data, err := json.Marshal(map[string]interface{}{
		"status": "ready", "pid": os.Getpid(), "host_id": host,
		"agent_epoch": epoch, "stage": "probes_attached_ring_reader_open",
	})
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(append(data, '\n'))
	return errors.Join(writeErr, file.Close())
}
