package contract

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"github.com/santhosh-tekuri/jsonschema/v5"
	"strconv"
)

//go:embed event.v1.schema.json
var schemas embed.FS
var schema *jsonschema.Schema

func init() {
	data, err := schemas.ReadFile("event.v1.schema.json")
	if err != nil {
		panic(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat = true
	if err = c.AddResource("event.json", bytes.NewReader(data)); err != nil {
		panic(err)
	}
	schema, err = c.Compile("event.json")
	if err != nil {
		panic(err)
	}
}
func Validate(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var e map[string]interface{}
	if err := decoder.Decode(&e); err != nil {
		return err
	}
	if err := schema.Validate(e); err != nil {
		return err
	}
	if len(data) > 16384 {
		return fmt.Errorf("event exceeds 16 KiB")
	}
	for _, key := range []string{"sequence", "event_time_mono_ns"} {
		if _, err := strconv.ParseUint(e[key].(string), 10, 64); err != nil {
			return err
		}
	}
	if e["exec_seq"] != nil && e["image_resolution_status"] == "image_unknown" {
		return fmt.Errorf("unknown image has exec sequence")
	}
	kind := e["event_type"].(string)
	result := e["result"].(map[string]interface{})
	o := e["object"].(map[string]interface{})
	switch kind {
	case "file.open", "file.read", "file.write", "process.exec_failed", "net.connect":
		rv, err := strconv.ParseInt(result["return_value"].(string), 10, 64)
		if err != nil {
			return err
		}
		status := result["status"].(string)
		errno := int64(0)
		if result["errno"] != nil {
			errno, _ = result["errno"].(json.Number).Int64()
		}
		if rv < 0 && (errno != -rv || (status != "failed" && status != "denied" && status != "pending")) {
			return fmt.Errorf("result conflict")
		}
		if rv >= 0 && (result["errno"] != nil || status != "succeeded") {
			return fmt.Errorf("errno success conflict")
		}
		if status == "pending" && (kind != "net.connect" || errno != 115) {
			return fmt.Errorf("invalid pending")
		}
		if kind == "file.read" || kind == "file.write" {
			count, _ := o["bytes_count"].(json.Number).Int64()
			want := rv
			if want < 0 {
				want = 0
			}
			if count != want {
				return fmt.Errorf("byte count mismatch")
			}
		}
		if kind == "process.exec_failed" && rv >= 0 {
			return fmt.Errorf("exec failure succeeded")
		}
		if kind == "file.open" {
			if rv < 0 && o["fd"] != nil {
				return fmt.Errorf("failure FD")
			}
			if rv >= 0 {
				fd, ok := o["fd"].(json.Number)
				if !ok {
					return fmt.Errorf("FD missing")
				}
				n, _ := fd.Int64()
				if n != rv {
					return fmt.Errorf("FD mismatch")
				}
			}
		}
	}
	if kind == "process.exec" || kind == "process.exec_failed" {
		count := 0
		for _, v := range o["argv"].([]interface{}) {
			count += len([]byte(v.(string))) + 1
		}
		n, _ := o["argv_bytes"].(json.Number).Int64()
		if int64(count) != n {
			return fmt.Errorf("argv byte mismatch")
		}
	}
	return nil
}
