package normalize

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

// LoadConfig rejects misspelled or missing scope fields before collecting.
// In particular, an omitted focus_uid must not silently narrow a cloud host to
// UID 0 and look like a fully monitored machine.
func LoadConfig(data []byte) (Config, error) {
	var cfg Config
	if !utf8.Valid(data) {
		return cfg, errors.New("agent configuration must use UTF-8")
	}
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
	var profileFields []map[string]json.RawMessage
	if raw, ok := fields["service_profiles"]; ok {
		if err := json.Unmarshal(raw, &profileFields); err != nil {
			return cfg, errors.New("service profiles must be objects")
		}
	}
	if len(profileFields) != len(cfg.ServiceProfiles) {
		return cfg, errors.New("service_profiles must use its declared configuration field name")
	}
	for index, profile := range cfg.ServiceProfiles {
		for _, name := range []string{"exe", "uid", "service"} {
			value, ok := profileFields[index][name]
			if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return cfg, errors.New("service profiles require explicit non-null exe, uid and service")
			}
		}
		if profile.UID == 0xffffffff {
			return cfg, errors.New("service profile uid must be between 0 and 4294967294")
		}
		if !path.IsAbs(profile.Exe) || path.Clean(profile.Exe) == "/" || strings.ContainsRune(profile.Exe, 0) || !utf8.ValidString(profile.Exe) || utf8.RuneCountInString(profile.Exe) > 4096 {
			return cfg, errors.New("service profiles require a valid absolute executable path of at most 4096 characters")
		}
		if strings.TrimSpace(profile.Service) == "" || strings.ContainsRune(profile.Service, 0) || !utf8.ValidString(profile.Service) || utf8.RuneCountInString(profile.Service) > 256 {
			return cfg, errors.New("service profiles require a nonblank service name of at most 256 characters")
		}
	}
	return cfg, nil
}
