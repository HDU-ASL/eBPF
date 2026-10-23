package normalize

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
)

// LoadConfig rejects misspelled or missing scope fields before collecting.
// In particular, an omitted focus_uid must not silently narrow a cloud host to
// UID 0 and look like a fully monitored machine.
func LoadConfig(data []byte) (Config, error) {
	var cfg Config
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&cfg); err != nil {
		return cfg, errors.New("invalid agent configuration shape")
	}
	if err := d.Decode(new(interface{})); err != io.EOF {
		return cfg, errors.New("agent configuration must contain one JSON object")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil || fields == nil {
		return cfg, errors.New("agent configuration must be an object")
	}
	if value, ok := fields["focus_uid"]; !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
		return cfg, errors.New("focus_uid must be explicit (4294967295 selects all UIDs)")
	}
	if !regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`).MatchString(cfg.HostID) {
		return cfg, errors.New("host_id must be the registered host UUID")
	}
	for name, value := range map[string]string{"token_file": cfg.TokenFile, "spool_dir": cfg.SpoolDir, "bpf_object": cfg.BPFObject} {
		if !path.IsAbs(value) || path.Clean(value) == "/" {
			return cfg, fmt.Errorf("%s must be an absolute Linux file or directory path", name)
		}
	}
	for _, profile := range cfg.ServiceProfiles {
		if !path.IsAbs(profile.Exe) || profile.Service == "" {
			return cfg, errors.New("service profiles require an absolute executable path and service name")
		}
	}
	return cfg, nil
}
