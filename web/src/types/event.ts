/* Generated from contracts/event.v1.schema.json. Run pnpm generate-types. */

export type EventV1 = {
  [k: string]: unknown;
} & {
  schema_version: 1;
  event_id: string;
  data_space_id: string;
  data_origin: "live" | "replay";
  source_origin: "live" | "synthetic";
  host_id: string;
  boot_id: string;
  agent_epoch: string;
  sequence: string;
  event_time_mono_ns: string;
  event_time_wall: string;
  event_type:
    | "process.fork"
    | "process.exec"
    | "process.exec_failed"
    | "process.thread_exit"
    | "process.exit"
    | "file.open"
    | "file.read"
    | "file.write"
    | "net.connect"
    | "net.state"
    | "sensor.health";
  proc_uid: string | null;
  exec_seq: number | null;
  image_resolution_status: "exec_observed" | "snapshot_observed" | "image_unknown";
  tgid: number | null;
  tid: number | null;
  parent_proc_uid: string | null;
  uid: number | null;
  euid: number | null;
  operation: string;
  result: unknown;
  object: unknown;
  capture_quality: {
    /**
     * @maxItems 32
     */
    flags: string[];
    truncated: boolean;
    /**
     * @maxItems 32
     */
    errors: string[];
    coverage: string;
  };
};
