package normalize

import (
	"encoding/json"
	"hostsec/agent/internal/record"
	"testing"
)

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
