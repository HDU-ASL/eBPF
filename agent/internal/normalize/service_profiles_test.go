package normalize

import (
	"encoding/json"
	"strings"
	"testing"
)

func serviceProfileConfig(profile string) []byte {
	return []byte(`{"host_id":"11111111-1111-4111-8111-111111111111","api_url":"https://localhost:8443","token_file":"/etc/host-agent/token","spool_dir":"/var/lib/host-agent","bpf_object":"/opt/hostsec/sensor_bpfel.o","focus_uid":4294967295,"service_profiles":[` + profile + `]}`)
}

func profileJSON(exe string, uid uint32, service string) string {
	data, _ := json.Marshal(map[string]interface{}{"exe": exe, "uid": uid, "service": service})
	return string(data)
}

func TestServiceProfilesRejectInvalidConfigurationBeforeCollection(t *testing.T) {
	cases := []struct{ name, profile string }{
		{"uid_missing", `{"exe":"/bin/program","service":"web"}`},
		{"uid_null", `{"exe":"/bin/program","uid":null,"service":"web"}`},
		{"uid_bool", `{"exe":"/bin/program","uid":true,"service":"web"}`},
		{"uid_string", `{"exe":"/bin/program","uid":"0","service":"web"}`},
		{"uid_fractional", `{"exe":"/bin/program","uid":1.5,"service":"web"}`},
		{"uid_negative", `{"exe":"/bin/program","uid":-1,"service":"web"}`},
		{"uid_overflow", `{"exe":"/bin/program","uid":4294967296,"service":"web"}`},
		{"uid_invalid_sentinel", profileJSON("/bin/program", 0xffffffff, "web")},
		{"exe_missing", `{"uid":0,"service":"web"}`},
		{"exe_null", `{"exe":null,"uid":0,"service":"web"}`},
		{"exe_relative", profileJSON("bin/program", 0, "web")},
		{"exe_root", profileJSON("/", 0, "web")},
		{"exe_clean_root", profileJSON("/bin/..", 0, "web")},
		{"exe_nul", profileJSON("/bin/program\x00", 0, "web")},
		{"exe_4097_characters", profileJSON("/"+strings.Repeat("x", 4096), 0, "web")},
		{"service_missing", `{"exe":"/bin/program","uid":0}`},
		{"service_null", `{"exe":"/bin/program","uid":0,"service":null}`},
		{"service_whitespace", profileJSON("/bin/program", 0, " \t\n")},
		{"service_nul", profileJSON("/bin/program", 0, "web\x00")},
		{"service_257_characters", profileJSON("/bin/program", 0, strings.Repeat("x", 257))},
		{"service_257_unicode_characters", profileJSON("/bin/program", 0, strings.Repeat("界", 257))},
		{"invalid_utf8", "{\"exe\":\"/bin/program\",\"uid\":0,\"service\":\"\xff\"}"},
		{"unknown_field", `{"exe":"/bin/program","uid":0,"service":"web","service_name":"typo"}`},
		{"null_profile", `null`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadConfig(serviceProfileConfig(tc.profile))
			if err != nil {
				return
			}
			if tc.name == "service_257_characters" {
				n := norm()
				n.Profiles = cfg.ServiceProfiles
				r := raw(2)
				r.UID = 0
				copy(r.Path[:], "/bin/program\x00")
				_, later := n.Event(r)
				t.Logf("accepted profile causes later exec normalization error: %v", later)
			}
			t.Error("invalid service profile accepted before collection")
		})
	}
}

func TestServiceProfilesAcceptExplicitUIDAndContractSizedUnicode(t *testing.T) {
	service := strings.Repeat("界", 256)
	for _, uid := range []uint32{0, 0xfffffffe} {
		cfg, err := LoadConfig(serviceProfileConfig(profileJSON("/bin/program", uid, service)))
		if err != nil || len(cfg.ServiceProfiles) != 1 || cfg.ServiceProfiles[0].UID != uid || cfg.ServiceProfiles[0].Service != service {
			t.Fatalf("valid explicit profile rejected or changed: %v", err)
		}
		n := norm()
		n.Profiles = cfg.ServiceProfiles
		r := raw(2)
		r.UID = uid
		copy(r.Path[:], "/bin/program\x00")
		data, err := n.Event(r)
		if err != nil {
			t.Fatalf("valid profile could not normalize an exec: %v", err)
		}
		var event map[string]interface{}
		if err := json.Unmarshal(data, &event); err != nil || event["object"].(map[string]interface{})["service"] != service {
			t.Fatal("configured service was not preserved")
		}
	}
	if _, err := LoadConfig(serviceProfileConfig(profileJSON("/"+strings.Repeat("x", 4095), 0, "web"))); err != nil {
		t.Fatalf("schema-sized executable path rejected: %v", err)
	}
}

func TestServiceProfilesRejectAmbiguousListField(t *testing.T) {
	data := serviceProfileConfig(profileJSON("/bin/program", 0, "web"))
	data = []byte(strings.Replace(string(data), `"service_profiles"`, `"Service_Profiles"`, 1))
	if _, err := LoadConfig(data); err == nil {
		t.Fatal("service profile list accepted without its declared field name")
	}
}
