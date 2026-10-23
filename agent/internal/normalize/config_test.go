package normalize

import (
	"strings"
	"testing"
)

func TestCloudHostScopeMustBeExplicitBeforeCollecting(t *testing.T) {
	valid := `{"host_id":"11111111-1111-4111-8111-111111111111","api_url":"https://localhost:8443","token_file":"/etc/host-agent/token","spool_dir":"/var/lib/host-agent","bpf_object":"/opt/hostsec/sensor_bpfel.o","focus_uid":4294967295}`
	if cfg, err := LoadConfig([]byte(valid)); err != nil || cfg.FocusUID != 0xffffffff {
		t.Fatalf("valid all-host configuration rejected: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(valid, `,"focus_uid":4294967295`, "", 1),
		strings.Replace(valid, `"focus_uid":4294967295`, `"focus_uid":null`, 1),
		strings.Replace(valid, `"focus_uid":4294967295`, `"focus_uid":4294967296`, 1),
		strings.Replace(valid, `"focus_uid"`, `"focus_id"`, 1),
		strings.Replace(valid, `11111111-1111-4111-8111-111111111111`, "REPLACE_REGISTERED_UUID", 1),
		strings.Replace(valid, `/var/lib/host-agent`, "relative-spool", 1),
		valid + `{}`, "null",
	} {
		if _, err := LoadConfig([]byte(bad)); err == nil {
			t.Fatal("unsafe or ambiguous configuration accepted")
		}
	}
	if cfg, err := LoadConfig([]byte(strings.Replace(valid, "4294967295", "0", 1))); err != nil || cfg.FocusUID != 0 {
		t.Fatal("explicit root-only scope must remain supported")
	}
}
