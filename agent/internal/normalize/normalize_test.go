package normalize

import (
	"encoding/json"
	"fmt"
	"hostsec/agent/internal/record"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestArbitraryLinuxArgvCannotStopNormalization(t *testing.T) {
	for _, args := range [][]string{
		{"/bin/program", string([]byte{0xff, 0xfe, 'x'})},
		{"/bin/program", strings.Repeat(string([]byte{0xff}), 255), strings.Repeat("x", 255)},
	} {
		r := raw(2)
		r.Argc = uint16(len(args))
		copy(r.Argv[:], strings.Join(args, "\x00")+"\x00")
		data, err := norm().Event(r)
		if err != nil {
			t.Fatalf("valid Linux argument bytes stopped the collector: %v", err)
		}
		var event map[string]interface{}
		_ = json.Unmarshal(data, &event)
		o := event["object"].(map[string]interface{})
		for _, value := range o["argv"].([]interface{}) {
			if !utf8.ValidString(value.(string)) {
				t.Fatal("argument was not normalized to UTF-8")
			}
		}
		if len(event["capture_quality"].(map[string]interface{})["errors"].([]interface{})) == 0 {
			t.Fatal("invalid UTF-8 replacement was hidden")
		}
	}
}

func TestRedactionExpansionRespectsArgvByteBudget(t *testing.T) {
	args := []string{"x", "--token", "z"}
	for i := 0; i < 14; i++ {
		args = append(args, strings.Repeat("a", 255))
	}
	args = append(args, strings.Repeat("b", 243), strings.Repeat("c", 255))
	r := raw(2)
	r.Argc = uint16(len(args))
	encoded := strings.Join(args, "\x00") + "\x00"
	if len(encoded) != 4096 {
		t.Fatalf("invalid boundary fixture: %d", len(encoded))
	}
	copy(r.Argv[:], encoded)
	data, err := norm().Event(r)
	if err != nil {
		t.Fatalf("redaction made a valid capture fail its contract: %v", err)
	}
	var event map[string]interface{}
	_ = json.Unmarshal(data, &event)
	o := event["object"].(map[string]interface{})
	if o["argv_bytes"].(float64) > 4096 || o["argv_truncated"] != true || event["capture_quality"].(map[string]interface{})["truncated"] != true {
		t.Fatal("expanded arguments exceeded the budget or hid truncation")
	}
	if o["argv"].([]interface{})[2] != "[REDACTED]" {
		t.Fatal("byte budgeting restored a secret")
	}
}

func TestSeparatedAPIKeyIsRedactedLikeEqualsForm(t *testing.T) {
	r := raw(2)
	r.Argc = 3
	copy(r.Argv[:], "program\x00--api-key\x00fixture-secret-canary\x00")
	data, err := norm().Event(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "fixture-secret-canary") {
		t.Fatal("space-separated API key was persisted")
	}
}

func TestJSONEscapingCannotStopExecCollection(t *testing.T) {
	r := raw(2)
	args := []string{"program"}
	for i := 0; i < 15; i++ {
		args = append(args, strings.Repeat("\x01", 255))
	}
	r.Argc = uint16(len(args))
	copy(r.Argv[:], strings.Join(args, "\x00")+"\x00")
	data, err := norm().Event(r)
	if err != nil {
		t.Fatalf("JSON expansion of legal Linux argv stopped collection: %v", err)
	}
	var event map[string]interface{}
	_ = json.Unmarshal(data, &event)
	if len(data) > 16384 || event["object"].(map[string]interface{})["argv_truncated"] != true || event["capture_quality"].(map[string]interface{})["truncated"] != true {
		t.Fatal("serialized event budget or truncation provenance is missing")
	}
}

func TestChildParentReferenceUsesConfirmedExecAlias(t *testing.T) {
	n := norm()
	r := raw(2)
	r.OldPID, r.Aux0, r.Aux1 = 3202, 1111, 3201
	data, err := n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	var parent map[string]interface{}
	_ = json.Unmarshal(data, &parent)
	r = raw(2)
	r.TGID = 5000
	r.TID = 5000
	r.LeaderStartNS = 6000
	r.ParentTGID, r.ParentStartNS = 3201, 1234
	data, err = n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	var child map[string]interface{}
	_ = json.Unmarshal(data, &child)
	if child["parent_proc_uid"] != parent["proc_uid"] {
		t.Fatal("child references a second, unconfirmed parent identity after thread exec")
	}
}

func TestGroupExitReleasesImageCapacityWithoutForgettingSocketOwner(t *testing.T) {
	n := norm()
	r := raw(2)
	if _, err := n.Event(r); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8191; i++ {
		n.Images.ObserveExec(fmt.Sprintf("other-%d", i), 1)
	}
	r.Kind, r.Return, r.Port, r.SocketKey, r.SocketGeneration = 9, -115, 443, 99, 100
	if _, err := n.Event(r); err != nil {
		t.Fatal(err)
	}
	r.Kind, r.Aux1 = 5, 1
	if _, err := n.Event(r); err != nil {
		t.Fatal(err)
	}
	r.Kind, r.Return = 10, (1<<16)|7
	data, err := n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	var closed map[string]interface{}
	_ = json.Unmarshal(data, &closed)
	if closed["object"].(map[string]interface{})["owner_exec_seq"] != float64(1) {
		t.Fatal("process exit forgot an active socket's initiating image")
	}
	r = raw(2)
	r.TGID = 3202
	r.TID = 3202
	r.LeaderStartNS = 1235
	data, err = n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	var next map[string]interface{}
	_ = json.Unmarshal(data, &next)
	if next["exec_seq"] != float64(1) {
		t.Fatal("exited process permanently occupied an image cache slot")
	}
}

func TestFullPathCacheStillRefreshesKnownObjectAndPreservesRawUnknown(t *testing.T) {
	n := norm()
	r := raw(6)
	r.Return = 3
	r.Inode = 42
	r.MountID = 1
	copy(r.Path[:], "/tmp/public")
	if _, err := n.Event(r); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4095; i++ {
		n.Paths[fmt.Sprintf("other-%d", i)] = "/tmp/other"
	}
	r.Path = [256]byte{}
	copy(r.Path[:], "/opt/lab/private/demo.conf")
	if _, err := n.Event(r); err != nil {
		t.Fatal(err)
	}
	r.Kind, r.Return, r.Flags = 7, 64, 2
	r.Path = [256]byte{}
	data, err := n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	var event map[string]interface{}
	_ = json.Unmarshal(data, &event)
	o := event["object"].(map[string]interface{})
	if o["path_display"] != "/opt/lab/private/demo.conf" || o["path_raw"] != nil || o["path_resolution"] != "path_unknown" {
		t.Fatal("full cache retained a stale path or pretended a historical display path was newly captured")
	}
	if len(n.Paths) != 4096 {
		t.Fatal("refreshing an existing object removed the cache bound")
	}
}

func norm() *Normalizer {
	return New("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333")
}
func raw(kind uint32) record.Raw {
	return record.Raw{Version: 1, Kind: kind, TGID: 3201, TID: 3201, LeaderStartNS: 1234, KernelExecID: 1, MonoNS: 9007199254740993}
}
func TestExecAndFailedDoesNotAdvance(t *testing.T) {
	n := norm()
	r := raw(2)
	copy(r.Path[:], "/bin/sh")
	copy(r.Argv[:], "/bin/sh\x00--token=secret\x00")
	r.Argc = 2
	data, err := n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	var e map[string]interface{}
	_ = json.Unmarshal(data, &e)
	if e["exec_seq"].(float64) != 1 || e["event_time_mono_ns"] != "9007199254740993" {
		t.Fatal("identity or time")
	}
	r.Kind = 3
	r.Return = -2
	if _, err = n.Event(r); err != nil {
		t.Fatal(err)
	}
	r.Kind = 7
	r.Return = 0
	r.Inode = 42
	r.DevMajor = 8
	r.MountID = 1
	if _, err = n.Event(r); err != nil {
		t.Fatal(err)
	}
	r.KernelExecID = 2
	data, err = n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(data, &e)
	if e["exec_seq"] != nil {
		t.Fatal("gap retains old image")
	}
}
func TestO_RDONLYAndEOF(t *testing.T) {
	n := norm()
	r := raw(6)
	r.Inode = 123
	r.DevMajor = 8
	r.MountID = 1
	r.Return = 3
	r.Aux1 = uint64(0xffffff9c)
	copy(r.Path[:], "/opt/lab/private/demo.conf")
	if _, err := n.Event(r); err != nil {
		t.Fatal(err)
	}
	r.Kind = 7
	r.Return = 0
	for i := range r.Path {
		r.Path[i] = 0
	}
	data, err := n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	var e map[string]interface{}
	_ = json.Unmarshal(data, &e)
	o := e["object"].(map[string]interface{})
	if o["path_display"] != "/opt/lab/private/demo.conf" || o["bytes_count"].(float64) != 0 {
		t.Fatal("file semantics")
	}
}
func TestNonleaderExecAliasPersistsForFutureEvents(t *testing.T) {
	n := norm()
	r := raw(2)
	r.OldPID = 3202
	r.Aux0 = 1111
	r.Aux1 = 3201
	first, err := n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	var exec map[string]interface{}
	_ = json.Unmarshal(first, &exec)
	r.Kind = 7
	r.Return = 0
	next, err := n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	var io map[string]interface{}
	_ = json.Unmarshal(next, &io)
	if exec["proc_uid"] != io["proc_uid"] || io["exec_seq"].(float64) != 1 {
		t.Fatal("nonleader exec identity discontinuity")
	}
}

func TestUnknownStateIsDiagnosticAndHasNoCallbackOwner(t *testing.T) {
	n := norm()
	r := raw(10)
	r.TGID = 0
	r.TID = 0
	r.LeaderStartNS = 0
	r.Flags = 12
	r.Port = 45678
	r.SocketGeneration = r.MonoNS
	r.Return = (2 << 16) | 1
	data, err := n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	var e map[string]interface{}
	_ = json.Unmarshal(data, &e)
	o := e["object"].(map[string]interface{})
	if e["proc_uid"] != nil || o["owner_proc_uid"] != nil || o["direction"] != "unknown" || e["result"].(map[string]interface{})["status"] != "state_changed" {
		t.Fatal("unknown callback incorrectly promoted")
	}
}

func TestUncertainExecDoesNotBecomeKnownOnLaterIO(t *testing.T) {
	n := norm()
	r := raw(2)
	if _, err := n.Event(r); err != nil {
		t.Fatal(err)
	}
	r.KernelExecID++
	r.Flags = 4 | 32
	if _, err := n.Event(r); err != nil {
		t.Fatal(err)
	}
	r.Kind, r.Flags, r.Return = 7, 0, 1
	data, err := n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	var event map[string]interface{}
	_ = json.Unmarshal(data, &event)
	if event["exec_seq"] != nil || event["image_resolution_status"] != "image_unknown" {
		t.Fatal("later I/O manufactured a resolved image after an uncertain exec")
	}
}

func TestRepeatedNonleaderExecKeepsOriginalProcessInstance(t *testing.T) {
	n := norm()
	r := raw(2)
	r.OldPID, r.Aux0, r.Aux1 = 3202, 1111, 3201
	first, err := n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	var initial map[string]interface{}
	_ = json.Unmarshal(first, &initial)
	r.Aux0 = r.LeaderStartNS
	r.LeaderStartNS++
	r.KernelExecID++
	next, err := n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	var later map[string]interface{}
	_ = json.Unmarshal(next, &later)
	if initial["proc_uid"] != later["proc_uid"] || later["exec_seq"].(float64) != 2 {
		t.Fatal("second thread exec abandoned the original process instance")
	}
}

func TestHistoricalSocketOwnerDoesNotInvalidateCurrentExec(t *testing.T) {
	n := norm()
	r := raw(2)
	if _, err := n.Event(r); err != nil {
		t.Fatal(err)
	}
	r.Kind, r.Return, r.Port, r.SocketKey, r.SocketGeneration = 9, -115, 443, 99, 100
	if _, err := n.Event(r); err != nil {
		t.Fatal(err)
	}
	r.Kind, r.Return, r.KernelExecID = 2, 0, 2
	if _, err := n.Event(r); err != nil {
		t.Fatal(err)
	}
	r.Kind, r.KernelExecID, r.Return = 10, 1, (2<<16)|1
	data, err := n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	var event map[string]interface{}
	_ = json.Unmarshal(data, &event)
	if event["exec_seq"] != float64(1) || event["object"].(map[string]interface{})["owner_exec_seq"] != float64(1) {
		t.Fatal("connection was reassigned to a later exec or lost its initiating image")
	}
	r.Kind, r.KernelExecID, r.Return = 7, 2, 1
	data, err = n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(data, &event)
	if event["exec_seq"] != float64(2) || event["image_resolution_status"] != "exec_observed" {
		t.Fatal("historical connection state invalidated the new executable image")
	}
}

func TestFailedConnectsCannotExhaustOwnerMappings(t *testing.T) {
	n := norm()
	r := raw(2)
	if _, err := n.Event(r); err != nil {
		t.Fatal(err)
	}
	r.Kind, r.Return, r.Port, r.SocketKey = 9, -111, 443, 99
	for i := uint64(1); i <= 4097; i++ {
		r.SocketGeneration = i
		if _, err := n.Event(r); err != nil {
			t.Fatal(err)
		}
	}
	if len(n.Owners) != 0 {
		t.Fatal("failed connections leaked permanent owner slots")
	}
	r.Return, r.SocketGeneration = -115, 5000
	data, err := n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	var event map[string]interface{}
	_ = json.Unmarshal(data, &event)
	if event["object"].(map[string]interface{})["owner_exec_seq"] != float64(1) {
		t.Fatal("failed connection history prevented a valid pending connection from retaining its owner")
	}
	if len(n.Owners) != 1 || event["result"].(map[string]interface{})["status"] != "pending" {
		t.Fatal("EINPROGRESS was reclaimed as a failed connection")
	}
	// A recycled socket address gets a distinct generation. Closing the older
	// instance cannot remove the new pending instance or transfer its owner.
	r.SocketGeneration = 6000
	if _, err := n.Event(r); err != nil {
		t.Fatal(err)
	}
	r.Kind, r.SocketGeneration, r.Return = 10, 5000, (1<<16)|7
	if _, err := n.Event(r); err != nil {
		t.Fatal(err)
	}
	if len(n.Owners) != 1 {
		t.Fatal("old close removed a reused socket generation")
	}
	r.SocketGeneration, r.Return = 6000, (2<<16)|1
	data, err = n.Event(r)
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(data, &event)
	if event["object"].(map[string]interface{})["owner_exec_seq"] != float64(1) || event["result"].(map[string]interface{})["status"] != "established" {
		t.Fatal("new socket generation lost its owner or established state")
	}
	r.Return = (1 << 16) | 7
	if _, err := n.Event(r); err != nil {
		t.Fatal(err)
	}
	if len(n.Owners) != 0 {
		t.Fatal("closed socket generation retained its owner")
	}
}
