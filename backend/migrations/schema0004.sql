-- Frozen PostgreSQL schema after migration 0004. Change through a new migration.
CREATE TABLE allowlist_versions (
	id VARCHAR(100) NOT NULL, 
	config JSONB NOT NULL, 
	PRIMARY KEY (id)
);
CREATE TABLE audit_logs (
	id VARCHAR(36) NOT NULL, 
	user_id VARCHAR(36), 
	action VARCHAR(100) NOT NULL, 
	payload JSONB NOT NULL, 
	PRIMARY KEY (id)
);
CREATE TABLE entities (
	id VARCHAR(100) NOT NULL, 
	space VARCHAR(100) NOT NULL, 
	entity_uid VARCHAR(256) NOT NULL, 
	kind VARCHAR(30) NOT NULL, 
	payload JSONB NOT NULL, 
	PRIMARY KEY (id)
);
CREATE TABLE events (
	id VARCHAR(36) NOT NULL, 
	space VARCHAR(100) NOT NULL, 
	event_id VARCHAR(256) NOT NULL, 
	host_id VARCHAR(36) NOT NULL, 
	boot_id VARCHAR(36) NOT NULL, 
	proc_uid VARCHAR(256), 
	event_type VARCHAR(40) NOT NULL, 
	mono_ns NUMERIC(20, 0) NOT NULL, 
	sequence NUMERIC(20, 0) NOT NULL, 
	digest VARCHAR(64) NOT NULL, 
	payload JSONB NOT NULL, 
	ingested_at NUMERIC(20, 0) NOT NULL, 
	late BOOLEAN NOT NULL, 
	evaluated BOOLEAN NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (space, event_id)
);
CREATE INDEX ix_events_partition_time ON events (space, host_id, boot_id, mono_ns);
CREATE INDEX ix_events_process_time ON events (space, proc_uid, mono_ns);
CREATE TABLE hosts (
	id VARCHAR(36) NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	heartbeat JSONB NOT NULL, 
	last_seen NUMERIC(20, 0) NOT NULL, 
	PRIMARY KEY (id)
);
CREATE TABLE idempotency_keys (
	id VARCHAR(100) NOT NULL, 
	digest VARCHAR(64) NOT NULL, 
	job_id VARCHAR(36), 
	PRIMARY KEY (id)
);
CREATE TABLE incidents (
	id VARCHAR(100) NOT NULL, 
	space VARCHAR(100) NOT NULL, 
	payload JSONB NOT NULL, 
	PRIMARY KEY (id)
);
CREATE TABLE ingest_batches (
	id VARCHAR(160) NOT NULL, 
	batch_id VARCHAR(36) NOT NULL, 
	space VARCHAR(100) NOT NULL, 
	digest VARCHAR(64) NOT NULL, 
	ack JSONB NOT NULL, 
	created_at NUMERIC(20, 0) NOT NULL, 
	PRIMARY KEY (id)
);
CREATE TABLE observed_facts (
	id VARCHAR(100) NOT NULL, 
	space VARCHAR(100) NOT NULL, 
	payload JSONB NOT NULL, 
	PRIMARY KEY (id)
);
CREATE TABLE processor_state (
	id VARCHAR(200) NOT NULL, 
	version INTEGER NOT NULL, 
	max_mono_ns NUMERIC(20, 0) NOT NULL, 
	late_not_evaluated INTEGER NOT NULL, 
	PRIMARY KEY (id)
);
CREATE TABLE rule_versions (
	id VARCHAR(100) NOT NULL, 
	rule_id VARCHAR(50) NOT NULL, 
	version INTEGER NOT NULL, 
	config JSONB NOT NULL, 
	active BOOLEAN NOT NULL, 
	regression JSONB NOT NULL, 
	PRIMARY KEY (id)
);
CREATE TABLE users (
	id VARCHAR(36) NOT NULL, 
	username VARCHAR(120) NOT NULL, 
	password_hash TEXT NOT NULL, 
	role VARCHAR(20) NOT NULL, 
	disabled BOOLEAN NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (username)
);
CREATE TABLE alerts (
	id VARCHAR(100) NOT NULL, 
	space VARCHAR(100) NOT NULL, 
	host_id VARCHAR(36) NOT NULL, 
	boot_id VARCHAR(36) NOT NULL, 
	incident_id VARCHAR(100) NOT NULL, 
	category VARCHAR(50) NOT NULL, 
	evidence_version INTEGER NOT NULL, 
	review_version INTEGER NOT NULL, 
	status VARCHAR(30) NOT NULL, 
	payload JSONB NOT NULL, 
	hits JSONB NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(incident_id) REFERENCES incidents (id)
);
CREATE TABLE connections (
	id VARCHAR(100) NOT NULL, 
	payload JSONB NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(id) REFERENCES entities (id)
);
CREATE TABLE detection_tasks (
	id VARCHAR(36) NOT NULL, 
	batch_key VARCHAR(160) NOT NULL, 
	status VARCHAR(20) NOT NULL, 
	attempts INTEGER DEFAULT '0' NOT NULL, 
	retry_after NUMERIC(20, 0) DEFAULT '0' NOT NULL, 
	error_code VARCHAR(100), 
	event_ids JSONB NOT NULL, 
	partition JSONB NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (batch_key), 
	FOREIGN KEY(batch_key) REFERENCES ingest_batches (id)
);
CREATE INDEX ix_detection_tasks_ready ON detection_tasks (status, retry_after, id);
CREATE TABLE entity_edges (
	id VARCHAR(100) NOT NULL, 
	space VARCHAR(100) NOT NULL, 
	source VARCHAR(100) NOT NULL, 
	target VARCHAR(100) NOT NULL, 
	payload JSONB NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(source) REFERENCES entities (id), 
	FOREIGN KEY(target) REFERENCES entities (id)
);
CREATE TABLE file_objects (
	id VARCHAR(100) NOT NULL, 
	payload JSONB NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(id) REFERENCES entities (id)
);
CREATE TABLE host_credentials (
	id VARCHAR(64) NOT NULL, 
	host_id VARCHAR(36) NOT NULL, 
	revoked BOOLEAN NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(host_id) REFERENCES hosts (id)
);
CREATE TABLE process_images (
	id VARCHAR(100) NOT NULL, 
	process_id VARCHAR(100) NOT NULL, 
	exec_seq INTEGER, 
	event_id VARCHAR(256) NOT NULL, 
	payload JSONB NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(process_id) REFERENCES entities (id)
);
CREATE TABLE process_instances (
	id VARCHAR(100) NOT NULL, 
	parent_uid VARCHAR(256), 
	payload JSONB NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(id) REFERENCES entities (id)
);
CREATE TABLE ssh_hosts (
	host_id VARCHAR(36) NOT NULL, 
	address VARCHAR(253) NOT NULL, 
	port INTEGER NOT NULL, 
	username VARCHAR(128) NOT NULL, 
	fingerprint VARCHAR(80) NOT NULL, 
	created_at NUMERIC(20, 0) NOT NULL, 
	PRIMARY KEY (host_id), 
	FOREIGN KEY(host_id) REFERENCES hosts (id)
);
CREATE TABLE ssh_saved_credentials (
	host_id VARCHAR(36) NOT NULL, 
	owner_id VARCHAR(36) NOT NULL, 
	ciphertext TEXT NOT NULL, 
	updated_at NUMERIC(20, 0) NOT NULL, 
	PRIMARY KEY (host_id, owner_id), 
	FOREIGN KEY(host_id) REFERENCES hosts (id), 
	FOREIGN KEY(owner_id) REFERENCES users (id)
);
CREATE TABLE user_sessions (
	id VARCHAR(64) NOT NULL, 
	user_id VARCHAR(36) NOT NULL, 
	expires_at NUMERIC(20, 0) NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(user_id) REFERENCES users (id)
);
CREATE TABLE evidence_snapshots (
	id VARCHAR(100) NOT NULL, 
	alert_id VARCHAR(100) NOT NULL, 
	evidence_version INTEGER NOT NULL, 
	policy_hash VARCHAR(64) NOT NULL, 
	status VARCHAR(20) NOT NULL, 
	digest VARCHAR(64) NOT NULL, 
	content JSONB NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (alert_id, evidence_version, policy_hash), 
	FOREIGN KEY(alert_id) REFERENCES alerts (id)
);
CREATE TABLE feedback (
	id VARCHAR(36) NOT NULL, 
	alert_id VARCHAR(100) NOT NULL, 
	user_id VARCHAR(36) NOT NULL, 
	payload JSONB NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(alert_id) REFERENCES alerts (id), 
	FOREIGN KEY(user_id) REFERENCES users (id)
);
CREATE TABLE analysis_jobs (
	id VARCHAR(36) NOT NULL, 
	alert_id VARCHAR(100) NOT NULL, 
	snapshot_id VARCHAR(100) NOT NULL, 
	config_hash VARCHAR(64) NOT NULL, 
	replicate_id INTEGER NOT NULL, 
	status VARCHAR(20) NOT NULL, 
	lease_token INTEGER NOT NULL, 
	lease_until NUMERIC(20, 0) NOT NULL, 
	first_claim_at NUMERIC(20, 0) NOT NULL, 
	deadline NUMERIC(20, 0) NOT NULL, 
	retry_after NUMERIC(20, 0) NOT NULL, 
	retries INTEGER NOT NULL, 
	cancel_requested BOOLEAN NOT NULL, 
	error_code VARCHAR(100), 
	config JSONB NOT NULL, 
	budget JSONB NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (alert_id, snapshot_id, config_hash, replicate_id), 
	FOREIGN KEY(alert_id) REFERENCES alerts (id), 
	FOREIGN KEY(snapshot_id) REFERENCES evidence_snapshots (id)
);
CREATE TABLE snapshot_members (
	id VARCHAR(160) NOT NULL, 
	snapshot_id VARCHAR(100) NOT NULL, 
	event_row_id VARCHAR(36) NOT NULL, 
	event_id VARCHAR(256) NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(snapshot_id) REFERENCES evidence_snapshots (id), 
	FOREIGN KEY(event_row_id) REFERENCES events (id) ON DELETE RESTRICT
);
CREATE TABLE analysis_attempts (
	id VARCHAR(100) NOT NULL, 
	job_id VARCHAR(36) NOT NULL, 
	lease_token INTEGER NOT NULL, 
	served JSONB NOT NULL, 
	usage JSONB NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(job_id) REFERENCES analysis_jobs (id)
);
CREATE TABLE analysis_results (
	id VARCHAR(100) NOT NULL, 
	job_id VARCHAR(36) NOT NULL, 
	attempt_id VARCHAR(100) NOT NULL, 
	payload JSONB NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (job_id), 
	FOREIGN KEY(job_id) REFERENCES analysis_jobs (id), 
	FOREIGN KEY(attempt_id) REFERENCES analysis_attempts (id)
);
CREATE TABLE tool_audit (
	id VARCHAR(36) NOT NULL, 
	attempt_id VARCHAR(100) NOT NULL, 
	payload JSONB NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(attempt_id) REFERENCES analysis_attempts (id)
);
