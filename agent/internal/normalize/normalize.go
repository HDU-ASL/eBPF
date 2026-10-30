package normalize

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hostsec/agent/internal/contract"
	"hostsec/agent/internal/identity"
	"hostsec/agent/internal/record"
	"net"
	"strconv"
	"time"
)

type Config struct {
	HostID          string           `json:"host_id"`
	APIURL          string           `json:"api_url"`
	TokenFile       string           `json:"token_file"`
	SpoolDir        string           `json:"spool_dir"`
	BPFObject       string           `json:"bpf_object"`
	FocusUID        uint32           `json:"focus_uid"`
	ServiceProfiles []ServiceProfile `json:"service_profiles"`
}
type ServiceProfile struct {
	Exe     string `json:"exe"`
	UID     uint32 `json:"uid"`
	Service string `json:"service"`
}
type Normalizer struct {
	Aliases           map[string]string
	Profiles          []ServiceProfile
	ClockOffset       int64
	ClockReady        bool
	Host, Boot, Epoch string
	Seq               uint64
	Images            *identity.Images
	Paths             map[string]string
	Owners            map[string]map[string]interface{}
}

func New(host, boot, epoch string) *Normalizer {
	return &Normalizer{Aliases: map[string]string{}, Host: host, Boot: boot, Epoch: epoch, Images: identity.NewImages(), Paths: map[string]string{}, Owners: map[string]map[string]interface{}{}}
}
func u(v uint64) string             { return strconv.FormatUint(v, 10) }
func ptr(v interface{}) interface{} { return v }
func (n *Normalizer) processUID(tgid uint32, start uint64) string {
	physical := identity.Process(n.Host, n.Boot, tgid, start)
	if alias, ok := n.Aliases[physical]; ok {
		return alias
	}
	return physical
}
func (n *Normalizer) File(r record.Raw) map[string]interface{} {
	var uid interface{}
	var inode, mount interface{}
	var major, minor interface{}
	if r.Inode != 0 && r.Flags&16 == 0 {
		uid = identity.File(n.Host, n.Boot, n.Epoch, r.MountID, r.DevMajor, r.DevMinor, r.Inode)
		inode = u(r.Inode)
		mount = u(r.MountID)
		major = r.DevMajor
		minor = r.DevMinor
	}
	path := record.CString(r.Path[:])
	var rawPath interface{}
	if path != "" {
		rawPath = path
	}
	resolution := "kernel_open"
	if uid == nil {
		resolution = "raw_only"
	}
	if r.Flags&2 != 0 && path != "" {
		resolution = "raw_only"
	}
	if r.Kind == 6 && path != "" && uid != nil && r.Flags&2 == 0 {
		if _, known := n.Paths[uid.(string)]; known || len(n.Paths) < 4096 {
			n.Paths[uid.(string)] = path
		}
	}
	if path == "" && uid != nil {
		path = n.Paths[uid.(string)]
		resolution = "path_unknown"
	}
	var display interface{}
	if path != "" {
		display = path
	} else {
		resolution = "path_unknown"
	}
	return map[string]interface{}{"file_uid": uid, "path_raw": rawPath, "path_display": display, "path_resolution": resolution, "dev_major": major, "dev_minor": minor, "inode": inode, "mount_context": mount, "lifecycle_quality": "unconfirmed", "i_generation": nil, "observed_write_generation": uint32(0)}
}
func (n *Normalizer) Event(r record.Raw) ([]byte, error) {
	n.Seq++
	physical := identity.Process(n.Host, n.Boot, r.TGID, r.LeaderStartNS)
	uid := physical
	if alias, ok := n.Aliases[physical]; ok {
		uid = alias
	}
	if r.Kind == 2 && r.OldPID != 0 && r.OldPID != r.TGID {
		if r.Aux0 != 0 && r.Aux1 != 0 {
			previous := identity.Process(n.Host, n.Boot, uint32(r.Aux1), r.Aux0)
			uid = previous
			if alias, ok := n.Aliases[previous]; ok {
				uid = alias
			}
			if _, exists := n.Aliases[physical]; exists || len(n.Aliases) < 8192 {
				n.Aliases[physical] = uid
			} else {
				uid = physical
				r.Flags |= 4 | 32
			}
		} else {
			r.Flags |= 4
		}
	}
	if !n.ClockReady {
		n.ClockOffset = time.Now().UnixNano() - int64(r.MonoNS)
		n.ClockReady = true
	}
	var seq *uint32
	if r.Kind == 9 || r.Kind == 10 {
		seq = n.Images.Lookup(uid, r.KernelExecID)
	} else {
		seq = n.Images.Resolve(uid, r.KernelExecID)
	}
	flags := []string{}
	for bit, name := range map[uint32]string{1: "truncated", 2: "path_unknown", 4: "identity_uncertain", 8: "owner_unknown", 16: "object_unknown", 32: "exec_evidence_gap"} {
		if r.Flags&bit != 0 {
			flags = append(flags, name)
		}
	}
	imageStatus := "image_unknown"
	if seq != nil {
		imageStatus = "exec_observed"
	}
	var parent interface{}
	if r.ParentTGID != 0 && r.ParentStartNS != 0 {
		parent = n.processUID(r.ParentTGID, r.ParentStartNS)
	}
	e := map[string]interface{}{"schema_version": 1, "event_id": fmt.Sprintf("%s:%s:%s:%d", n.Host, n.Boot, n.Epoch, n.Seq), "data_space_id": "live", "data_origin": "live", "source_origin": "live", "host_id": n.Host, "boot_id": n.Boot, "agent_epoch": n.Epoch, "sequence": u(n.Seq), "event_time_mono_ns": u(r.MonoNS), "event_time_wall": time.Unix(0, n.ClockOffset+int64(r.MonoNS)).UTC().Format(time.RFC3339Nano), "proc_uid": uid, "exec_seq": seq, "image_resolution_status": imageStatus, "tgid": r.TGID, "tid": r.TID, "parent_proc_uid": parent, "uid": r.UID, "euid": r.EUID, "capture_quality": map[string]interface{}{"flags": flags, "truncated": r.Flags&1 != 0, "errors": []string{}, "coverage": "P0-scoped-sync-vfs-ipv4-tcp;wall-anchor-estimated"}}
	if r.TGID == 0 {
		e["proc_uid"] = nil
		e["tgid"] = nil
		e["tid"] = nil
		e["uid"] = nil
		e["euid"] = nil
		e["exec_seq"] = nil
		e["image_resolution_status"] = "image_unknown"
	}
	result := map[string]interface{}{}
	o := map[string]interface{}{}
	kind, operation := "", ""
	syscall := func() {
		status := "succeeded"
		var errno interface{}
		if r.Return < 0 {
			status = "failed"
			errno = -r.Return
			if r.Return == -13 || r.Return == -1 {
				status = "denied"
			}
		}
		result = map[string]interface{}{"status": status, "return_value": strconv.FormatInt(r.Return, 10), "errno": errno}
	}
	switch r.Kind {
	case 1:
		kind = "process.fork"
		operation = "fork"
		creation := "process"
		status := "created"
		if uint32(r.Aux0) == r.TGID {
			creation = "thread"
			status = "thread_created"
		}
		o = map[string]interface{}{"child_proc_uid": n.processUID(uint32(r.Aux0), uint64(r.Return)), "child_tgid": uint32(r.Aux0), "child_tid": uint32(r.Aux1), "child_start_ns": u(uint64(r.Return)), "creation_type": creation}
		result["status"] = status
	case 2, 3:
		kind = "process.exec"
		operation = "exec"
		result["status"] = "executed"
		if r.Kind == 3 {
			kind = "process.exec_failed"
			syscall()
		} else {
			var v uint32
			if r.Flags&4 == 0 {
				v = n.Images.ObserveExec(uid, r.KernelExecID)
			} else {
				// An uncertain exec has no resolved image in the backend. Never
				// let later I/O resolve to an image this event did not establish.
				n.Images.Invalidate(uid)
			}
			if v != 0 {
				e["exec_seq"] = v
				e["image_resolution_status"] = "exec_observed"
			} else {
				e["exec_seq"] = nil
				e["image_resolution_status"] = "image_unknown"
			}
		}
		argv, size, truncated, invalidUTF8 := normalizeArgv(r.Argv[:], int(r.Argc))
		capture := e["capture_quality"].(map[string]interface{})
		if invalidUTF8 {
			capture["errors"] = []string{"argv_invalid_utf8_replaced"}
		}
		if truncated {
			if r.Flags&1 == 0 {
				capture["flags"] = append(capture["flags"].([]string), "truncated")
			}
			r.Flags |= 1
			capture["truncated"] = true
		}
		var file interface{}
		if r.Inode != 0 {
			file = n.File(r)
		}
		var exe interface{}
		var service interface{}
		path := record.CString(r.Path[:])
		if path != "" && r.Flags&2 == 0 {
			exe = path
			for _, p := range n.Profiles {
				if p.Exe == path && p.UID == r.UID {
					service = p.Service
				}
			}
		}
		o = map[string]interface{}{"exe_path": exe, "exe_file": file, "argv": argv, "argv_bytes": size, "argv_truncated": r.Flags&1 != 0, "leader_start_ns": u(r.LeaderStartNS), "kernel_exec_id": r.KernelExecID, "old_pid": r.OldPID, "identity_uncertain": r.Flags&4 != 0, "snapshot_source": false, "cwd": nil, "service": service, "task_boundary": false}
	case 4, 5:
		kind = "process.thread_exit"
		operation = "exit"
		result["status"] = "thread_exited"
		group := r.Kind == 5 && r.Aux1 == 1
		if group {
			kind = "process.exit"
			result["status"] = "exited"
			n.Images.Retire(uid)
		}
		o = map[string]interface{}{"exit_code": r.Aux0, "group_dead": group}
	case 6, 7, 8:
		o = n.File(r)
		syscall()
		if r.Kind == 6 {
			kind = "file.open"
			operation = "open"
			var fd interface{}
			if r.Return >= 0 {
				fd = r.Return
			}
			o["fd"] = fd
			o["flags"] = uint32(r.Aux0)
			o["dirfd"] = int32(r.Aux1)
		} else {
			kind = "file.read"
			operation = "read"
			if r.Kind == 8 {
				kind = "file.write"
				operation = "write"
			}
			count := r.Return
			if count < 0 {
				count = 0
			}
			o["bytes_count"] = count
			o["synchronous"] = true
		}
	case 9, 10:
		conn := identity.Connection(n.Host, n.Boot, r.Aux0, r.SocketKey, r.SocketGeneration)
		owner, known := n.Owners[conn]
		if !known && r.Flags&8 == 0 {
			owner = map[string]interface{}{"proc": uid, "seq": seq}
			if len(n.Owners) < 4096 {
				n.Owners[conn] = owner
			} else {
				owner = nil
			}
		}
		var ownerUID, ownerSeq interface{}
		quality := "owner_unknown"
		if owner != nil {
			ownerUID = owner["proc"]
			ownerSeq = owner["seq"]
			quality = "initiation_mapping"
			// C network records carry the socket initiator, including its old
			// kernel exec ID. Resolve this event to that recorded image without
			// changing the task's current image after a later exec.
			e["exec_seq"] = ownerSeq
			e["image_resolution_status"] = "image_unknown"
			if value, ok := ownerSeq.(*uint32); ok && value != nil {
				e["image_resolution_status"] = "exec_observed"
			}
		}
		ip := make([]byte, 4)
		binary.LittleEndian.PutUint32(ip, uint32(r.Aux1))
		o = map[string]interface{}{"connection_id": conn, "family": "AF_INET", "protocol": "TCP", "net_namespace": u(r.Aux0), "socket_generation": u(r.SocketGeneration), "direction": "active", "dst_ip": net.IP(ip).String(), "dst_port": r.Port, "owner_proc_uid": ownerUID, "owner_exec_seq": ownerSeq, "owner_quality": quality, "old_state": nil, "new_state": nil}
		if r.Flags&8 != 0 {
			o["direction"] = "unknown"
		}
		if r.Kind == 9 {
			kind = "net.connect"
			operation = "connect"
			syscall()
			if r.Return == -115 {
				result["status"] = "pending"
			} else if r.Return < 0 {
				delete(n.Owners, conn)
			}
		} else {
			kind = "net.state"
			operation = "state"
			o["old_state"] = tcpState(uint32(r.Return) >> 16)
			o["new_state"] = tcpState(uint32(r.Return) & 65535)
			status := "state_changed"
			if uint32(r.Return)&65535 == 1 && r.Flags&8 == 0 {
				status = "established"
			}
			if uint32(r.Return)&65535 == 7 && r.Flags&8 == 0 {
				status = "closed"
				delete(n.Owners, conn)
			}
			result["status"] = status
		}
	default:
		return nil, fmt.Errorf("unsupported raw event kind %d", r.Kind)
	}
	e["event_type"] = kind
	e["operation"] = operation
	e["result"] = result
	e["object"] = o
	data, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	// Valid argv bytes such as control characters can expand sixfold in JSON.
	// Keep the observed prefix and explicitly truncate tail arguments instead
	// of letting one process exceed the event contract and stop collection.
	if r.Kind == 2 || r.Kind == 3 {
		argv := o["argv"].([]string)
		for len(data) > 16384 && len(argv) > 0 {
			last := argv[len(argv)-1]
			argv = argv[:len(argv)-1]
			o["argv"] = argv
			o["argv_bytes"] = o["argv_bytes"].(int) - len(last) - 1
			o["argv_truncated"] = true
			capture := e["capture_quality"].(map[string]interface{})
			if capture["truncated"] != true {
				capture["flags"] = append(capture["flags"].([]string), "truncated")
			}
			capture["truncated"] = true
			data, err = json.Marshal(e)
			if err != nil {
				return nil, err
			}
		}
	}
	if err = contract.Validate(data); err != nil {
		return nil, err
	}
	return data, nil
}
func tcpState(v uint32) string {
	switch v {
	case 1:
		return "ESTABLISHED"
	case 2:
		return "SYN_SENT"
	case 7:
		return "CLOSE"
	default:
		return fmt.Sprintf("TCP_%d", v)
	}
}
