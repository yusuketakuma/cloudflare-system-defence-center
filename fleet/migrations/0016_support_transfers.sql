-- R4c-1 only. Artifact bodies live in private R2; this database stores identities,
-- bounded control staging, reservations and durable evidence. Phase and denial are
-- independent: reconciliation/cleanup must never erase a cancellation or expiry.
CREATE TABLE support_transfers (
 tenant_id TEXT NOT NULL, transfer_id TEXT NOT NULL, artifact_id TEXT NOT NULL,
 device_id TEXT NOT NULL, case_id TEXT NOT NULL, installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 binding TEXT NOT NULL CHECK(json_valid(binding) AND json_type(binding)='object'),
 intent_hash TEXT NOT NULL CHECK(length(intent_hash)=64 AND intent_hash NOT GLOB '*[^0-9a-f]*'),
 propose_hash TEXT NOT NULL CHECK(length(propose_hash)=64 AND propose_hash NOT GLOB '*[^0-9a-f]*'),
 max_bytes INTEGER NOT NULL CHECK(typeof(max_bytes)='integer' AND max_bytes BETWEEN 1 AND 1048576),
 approval_id TEXT,
 approval_hash TEXT CHECK(approval_hash IS NULL OR (length(approval_hash)=64 AND approval_hash NOT GLOB '*[^0-9a-f]*')),
 approver_issuer TEXT, approver_subject TEXT,
 approved_by TEXT CHECK(approved_by IS NULL OR (length(approved_by)=64 AND approved_by NOT GLOB '*[^0-9a-f]*')),
 request_hash TEXT CHECK(request_hash IS NULL OR (length(request_hash)=64 AND request_hash NOT GLOB '*[^0-9a-f]*')),
 signed_request TEXT CHECK(signed_request IS NULL OR (json_valid(signed_request) AND json_type(signed_request)='object')),
 envelope TEXT CHECK(envelope IS NULL OR (json_valid(envelope) AND json_type(envelope)='object')),
 sha256 TEXT CHECK(sha256 IS NULL OR (length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*')),
 size INTEGER CHECK(size IS NULL OR (typeof(size)='integer' AND size BETWEEN 1 AND max_bytes)),
 content_source TEXT CHECK(content_source IS NULL OR (typeof(content_source)='text' AND length(CAST(content_source AS BLOB))<=16384
  AND json_valid(content_source) AND json_type(content_source)='object')),
 object_key TEXT UNIQUE CHECK(object_key IS NULL OR (length(object_key) BETWEEN 1 AND 1024)),
 object_version TEXT CHECK(object_version IS NULL OR length(object_version)>0),
 manifest_hash TEXT CHECK(manifest_hash IS NULL OR (length(manifest_hash)=64 AND manifest_hash NOT GLOB '*[^0-9a-f]*')),
 local_receipt_id TEXT, prepare_hash TEXT CHECK(prepare_hash IS NULL OR (length(prepare_hash)=64 AND prepare_hash NOT GLOB '*[^0-9a-f]*')),
 put_attempt_id TEXT,
 state TEXT NOT NULL DEFAULT 'prepared' CHECK(state IN ('prepared','receiving','staged','validated','available','reconciling','deleted')),
 deny_reason TEXT NOT NULL DEFAULT 'none' CHECK(deny_reason IN ('none','revoked','expired','rejected')),
 revision INTEGER NOT NULL DEFAULT 0 CHECK(typeof(revision)='integer' AND revision>=0),
 attempts_used INTEGER NOT NULL DEFAULT 0 CHECK(typeof(attempts_used)='integer' AND attempts_used BETWEEN 0 AND 4),
 active_attempt_id TEXT,
 issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, content_expires_at INTEGER NOT NULL,
 prepared_at INTEGER, available_at INTEGER, cleanup_started_at INTEGER, last_checked_at INTEGER,
 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
 CHECK(length(transfer_id)=36 AND substr(transfer_id,9,1)='-' AND substr(transfer_id,14,1)='-' AND substr(transfer_id,19,1)='-' AND substr(transfer_id,24,1)='-'
  AND length(replace(transfer_id,'-',''))=32 AND replace(transfer_id,'-','') NOT GLOB '*[^0-9a-f]*' AND substr(transfer_id,15,1)='4' AND substr(transfer_id,20,1) IN ('8','9','a','b')),
 CHECK(length(artifact_id)=36 AND substr(artifact_id,9,1)='-' AND substr(artifact_id,14,1)='-' AND substr(artifact_id,19,1)='-' AND substr(artifact_id,24,1)='-'
  AND length(replace(artifact_id,'-',''))=32 AND replace(artifact_id,'-','') NOT GLOB '*[^0-9a-f]*' AND substr(artifact_id,15,1)='4' AND substr(artifact_id,20,1) IN ('8','9','a','b')),
 CHECK(local_receipt_id IS NULL OR (length(local_receipt_id)=36 AND substr(local_receipt_id,9,1)='-' AND substr(local_receipt_id,14,1)='-' AND substr(local_receipt_id,19,1)='-' AND substr(local_receipt_id,24,1)='-'
  AND length(replace(local_receipt_id,'-',''))=32 AND replace(local_receipt_id,'-','') NOT GLOB '*[^0-9a-f]*' AND substr(local_receipt_id,15,1)='4' AND substr(local_receipt_id,20,1) IN ('8','9','a','b'))),
 CHECK(approval_id IS NULL OR (length(approval_id)=36 AND substr(approval_id,9,1)='-' AND substr(approval_id,14,1)='-' AND substr(approval_id,19,1)='-' AND substr(approval_id,24,1)='-'
  AND length(replace(approval_id,'-',''))=32 AND replace(approval_id,'-','') NOT GLOB '*[^0-9a-f]*' AND substr(approval_id,15,1)='4' AND substr(approval_id,20,1) IN ('8','9','a','b'))),
 CHECK(typeof(created_at)='integer' AND created_at>=0 AND typeof(updated_at)='integer' AND updated_at>=created_at
  AND typeof(issued_at)='integer' AND issued_at>=0 AND typeof(expires_at)='integer' AND expires_at>issued_at AND expires_at<=issued_at+1800000
  AND typeof(content_expires_at)='integer' AND content_expires_at>=expires_at AND content_expires_at<=issued_at+604800000),
 CHECK(prepared_at IS NULL OR (typeof(prepared_at)='integer' AND prepared_at>=created_at AND prepared_at<=expires_at)),
 CHECK(available_at IS NULL OR (typeof(available_at)='integer' AND available_at>=created_at AND available_at<content_expires_at)),
 CHECK(cleanup_started_at IS NULL OR (typeof(cleanup_started_at)='integer' AND cleanup_started_at>=created_at)),
 CHECK(last_checked_at IS NULL OR (typeof(last_checked_at)='integer' AND last_checked_at>=created_at)),
 CHECK((approval_id IS NULL AND approval_hash IS NULL AND approver_issuer IS NULL AND approver_subject IS NULL AND approved_by IS NULL)
  OR (approval_id IS NOT NULL AND approval_hash IS NOT NULL AND approver_issuer IS NOT NULL AND approver_subject IS NOT NULL AND approved_by IS NOT NULL)),
 CHECK(COALESCE(json_type(binding,'$.tenant')='text' AND json_extract(binding,'$.tenant')=tenant_id
  AND json_type(binding,'$.installation')='text' AND json_extract(binding,'$.installation')=installation_id
  AND json_type(binding,'$.device_id')='text' AND json_extract(binding,'$.device_id')=device_id
  AND json_type(binding,'$.case_id')='text' AND json_extract(binding,'$.case_id')=case_id
  AND json_type(binding,'$.environment')='text' AND json_extract(binding,'$.environment')=environment
  AND json_type(binding,'$.product')='text' AND json_extract(binding,'$.product')='hermes-mcs'
  AND json_type(binding,'$.audience')='text' AND length(json_extract(binding,'$.audience')) BETWEEN 1 AND 100
  AND json_type(binding,'$.realm_epoch')='text' AND length(json_extract(binding,'$.realm_epoch')) BETWEEN 1 AND 128
  AND json_type(binding,'$.policy_epoch')='integer' AND json_extract(binding,'$.policy_epoch')>=1
  AND json_type(binding,'$.device_epoch')='integer' AND json_extract(binding,'$.device_epoch')>=1
  AND json_type(binding,'$.case_epoch')='integer' AND json_extract(binding,'$.case_epoch')>=1
  AND json_type(binding,'$.local_consent_epoch')='integer' AND json_extract(binding,'$.local_consent_epoch')>=1
  AND json_type(binding,'$.policy_revision')='integer' AND json_extract(binding,'$.policy_revision')>=1
  AND json_type(binding,'$.policy_hash')='text' AND length(json_extract(binding,'$.policy_hash'))=64 AND json_extract(binding,'$.policy_hash') NOT GLOB '*[^0-9a-f]*'
  AND json_type(binding,'$.requested_by')='text' AND length(json_extract(binding,'$.requested_by'))=64 AND json_extract(binding,'$.requested_by') NOT GLOB '*[^0-9a-f]*'
  AND json_type(binding,'$.requester_issuer')='text' AND length(json_extract(binding,'$.requester_issuer'))>0
  AND json_type(binding,'$.requester_subject')='text' AND length(json_extract(binding,'$.requester_subject'))>0
  AND json_type(binding,'$.claim_id')='text' AND length(json_extract(binding,'$.claim_id'))=36
  AND json_type(binding,'$.key_id')='text' AND length(json_extract(binding,'$.key_id'))=36
  AND ((json_extract(binding,'$.direction')='device_to_central' AND json_extract(binding,'$.recipient_id')='csdc.support-case'
    AND ((json_extract(binding,'$.data_type')='diagnostic_report' AND json_extract(binding,'$.payload_schema')='sdc.support.diagnostic-report.v1' AND json_extract(binding,'$.generator_id')='mcs.diagnostic-report')
     OR (json_extract(binding,'$.data_type')='config_excerpt' AND json_extract(binding,'$.payload_schema')='sdc.support.config-excerpt.v1' AND json_extract(binding,'$.generator_id')='mcs.support-profile' AND max_bytes<=16384)))
   OR (json_extract(binding,'$.direction')='central_to_device' AND json_extract(binding,'$.data_type')='diagnostic_report'
    AND json_extract(binding,'$.payload_schema')='sdc.support.review-summary.v1' AND json_extract(binding,'$.generator_id')='csdc.support-review'
    AND json_extract(binding,'$.recipient_id')='mcs.support-viewer' AND max_bytes<=16384)),0)),
 CHECK(content_source IS NULL OR COALESCE(json_extract(binding,'$.direction')='central_to_device'
  AND json_extract(content_source,'$.schema_version')='sdc.support.review-summary.v1' AND json_extract(content_source,'$.case_id')=case_id,0)),
 PRIMARY KEY(tenant_id,transfer_id), UNIQUE(tenant_id,artifact_id), UNIQUE(tenant_id,approval_id),
 UNIQUE(tenant_id,transfer_id,case_id,device_id), UNIQUE(tenant_id,transfer_id,device_id),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id),
 FOREIGN KEY(tenant_id,case_id,installation_id,environment,device_id) REFERENCES support_cases(tenant_id,case_id,installation_id,environment,device_id),
 FOREIGN KEY(tenant_id,approver_issuer,approver_subject) REFERENCES admin_memberships(tenant_id,issuer,subject),
 FOREIGN KEY(tenant_id,put_attempt_id,transfer_id) REFERENCES support_transfer_attempts(tenant_id,attempt_id,transfer_id),
 FOREIGN KEY(tenant_id,active_attempt_id,transfer_id) REFERENCES support_transfer_attempts(tenant_id,attempt_id,transfer_id)
);
CREATE INDEX support_transfer_case ON support_transfers(tenant_id,case_id,created_at);
CREATE INDEX support_transfer_work ON support_transfers(state,deny_reason,content_expires_at,last_checked_at);

CREATE TABLE support_transfer_actions (
 tenant_id TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('propose','approve','revoke','poll','prepare','fetch','receipt','read')),
 action_id TEXT NOT NULL, transfer_id TEXT, case_id TEXT NOT NULL, device_id TEXT NOT NULL, key_id TEXT,
 actor_ref TEXT NOT NULL CHECK(length(actor_ref)=64 AND actor_ref NOT GLOB '*[^0-9a-f]*'),
 body_hash TEXT NOT NULL CHECK(length(body_hash)=64 AND body_hash NOT GLOB '*[^0-9a-f]*'),
 result TEXT NOT NULL CHECK(json_valid(result) AND json_type(result)='object'),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
 PRIMARY KEY(tenant_id,kind,action_id),
 FOREIGN KEY(tenant_id,transfer_id,case_id,device_id) REFERENCES support_transfers(tenant_id,transfer_id,case_id,device_id),
 FOREIGN KEY(tenant_id,case_id) REFERENCES support_cases(tenant_id,case_id),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id),
 FOREIGN KEY(tenant_id,device_id,key_id) REFERENCES device_credentials(tenant_id,device_id,key_id)
);

CREATE TABLE support_transfer_attempts (
 tenant_id TEXT NOT NULL, attempt_id TEXT NOT NULL, transfer_id TEXT NOT NULL,
 ordinal INTEGER NOT NULL CHECK(typeof(ordinal)='integer' AND ordinal BETWEEN 1 AND 4), owner_token TEXT NOT NULL,
 receive_state TEXT NOT NULL CHECK(receive_state IN ('active','validated','failed','stopped')),
 receive_expires_at INTEGER NOT NULL, put_started_at INTEGER, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
 CHECK(length(attempt_id)=36 AND substr(attempt_id,9,1)='-' AND substr(attempt_id,14,1)='-' AND substr(attempt_id,19,1)='-' AND substr(attempt_id,24,1)='-'
  AND length(replace(attempt_id,'-',''))=32 AND replace(attempt_id,'-','') NOT GLOB '*[^0-9a-f]*' AND substr(attempt_id,15,1)='4' AND substr(attempt_id,20,1) IN ('8','9','a','b')),
 CHECK(length(owner_token)=36 AND substr(owner_token,9,1)='-' AND substr(owner_token,14,1)='-' AND substr(owner_token,19,1)='-' AND substr(owner_token,24,1)='-'
  AND length(replace(owner_token,'-',''))=32 AND replace(owner_token,'-','') NOT GLOB '*[^0-9a-f]*' AND substr(owner_token,15,1)='4' AND substr(owner_token,20,1) IN ('8','9','a','b')),
 CHECK(typeof(created_at)='integer' AND created_at>=0 AND typeof(updated_at)='integer' AND updated_at>=created_at
  AND typeof(receive_expires_at)='integer' AND receive_expires_at>created_at),
 CHECK(put_started_at IS NULL OR (typeof(put_started_at)='integer' AND put_started_at>=created_at AND put_started_at<receive_expires_at)),
 PRIMARY KEY(tenant_id,attempt_id), UNIQUE(tenant_id,transfer_id,ordinal), UNIQUE(tenant_id,attempt_id,transfer_id),
 FOREIGN KEY(tenant_id,transfer_id) REFERENCES support_transfers(tenant_id,transfer_id)
);

CREATE TABLE support_transfer_io (
 tenant_id TEXT NOT NULL, io_id TEXT NOT NULL, transfer_id TEXT NOT NULL, attempt_id TEXT,
 kind TEXT NOT NULL CHECK(kind IN ('put','delete')),
 state TEXT NOT NULL CHECK(state IN ('intent','stored','exists','not_sent','delete_returned','unknown')),
 object_version TEXT CHECK(object_version IS NULL OR length(object_version)>0),
 code TEXT CHECK(code IS NULL OR (length(code) BETWEEN 1 AND 80 AND code NOT GLOB '*[^A-Z0-9_]*')),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
 ended_at INTEGER CHECK(ended_at IS NULL OR (typeof(ended_at)='integer' AND ended_at>=created_at)),
 CHECK((kind='put' AND attempt_id IS NOT NULL AND io_id=attempt_id AND state IN ('intent','stored','exists','not_sent','unknown'))
  OR (kind='delete' AND state IN ('intent','delete_returned','unknown'))),
 CHECK(state!='not_sent' OR (object_version IS NULL AND ended_at IS NOT NULL)),
 PRIMARY KEY(tenant_id,io_id),
 FOREIGN KEY(tenant_id,transfer_id) REFERENCES support_transfers(tenant_id,transfer_id),
 FOREIGN KEY(tenant_id,attempt_id,transfer_id) REFERENCES support_transfer_attempts(tenant_id,attempt_id,transfer_id)
);
CREATE UNIQUE INDEX support_transfer_one_put ON support_transfer_io(tenant_id,transfer_id) WHERE kind='put';

CREATE TABLE support_transfer_slots (
 tenant_id TEXT NOT NULL, device_id TEXT NOT NULL, transfer_id TEXT NOT NULL, attempt_id TEXT NOT NULL,
 acquired_at INTEGER NOT NULL CHECK(typeof(acquired_at)='integer' AND acquired_at>=0),
 updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer' AND updated_at>=acquired_at),
 PRIMARY KEY(tenant_id,device_id),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id),
 FOREIGN KEY(tenant_id,transfer_id,device_id) REFERENCES support_transfers(tenant_id,transfer_id,device_id),
 FOREIGN KEY(tenant_id,attempt_id,transfer_id) REFERENCES support_transfer_attempts(tenant_id,attempt_id,transfer_id)
);

CREATE TABLE support_transfer_authority (
 singleton INTEGER NOT NULL PRIMARY KEY CHECK(singleton=1),
 realm_epoch TEXT NOT NULL CHECK(length(realm_epoch) BETWEEN 1 AND 128),
 policy_revision INTEGER NOT NULL CHECK(typeof(policy_revision)='integer' AND policy_revision>=1),
 policy_hash TEXT NOT NULL CHECK(length(policy_hash)=64 AND policy_hash NOT GLOB '*[^0-9a-f]*'),
 updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer' AND updated_at>=0)
);
CREATE TABLE support_transfer_authority_receipts (
 approval_id TEXT NOT NULL PRIMARY KEY,
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64 AND payload_hash NOT GLOB '*[^0-9a-f]*'),
 realm_epoch TEXT NOT NULL CHECK(length(realm_epoch) BETWEEN 1 AND 128),
 policy_revision INTEGER NOT NULL CHECK(typeof(policy_revision)='integer' AND policy_revision>=1),
 policy_hash TEXT NOT NULL CHECK(length(policy_hash)=64 AND policy_hash NOT GLOB '*[^0-9a-f]*'),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
 UNIQUE(realm_epoch,policy_revision)
);
CREATE TABLE support_transfer_gc_cursors (
 prefix TEXT NOT NULL PRIMARY KEY CHECK(length(prefix) BETWEEN 1 AND 1024),
 realm_epoch TEXT NOT NULL CHECK(length(realm_epoch) BETWEEN 1 AND 128), cursor TEXT CHECK(cursor IS NULL OR length(cursor)>0),
 seen_cursors TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(seen_cursors) AND json_type(seen_cursors)='array'),
 complete INTEGER NOT NULL DEFAULT 0 CHECK(complete IN (0,1)),
 updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer' AND updated_at>=0)
);
CREATE TABLE support_transfer_orphans (
 object_key TEXT NOT NULL PRIMARY KEY CHECK(length(object_key) BETWEEN 1 AND 1024),
 realm_epoch TEXT NOT NULL CHECK(length(realm_epoch) BETWEEN 1 AND 128),
 first_seen_at INTEGER NOT NULL CHECK(typeof(first_seen_at)='integer' AND first_seen_at>=0),
 last_checked_at INTEGER NOT NULL CHECK(typeof(last_checked_at)='integer' AND last_checked_at>=first_seen_at),
 state TEXT NOT NULL DEFAULT 'manual' CHECK(state='manual')
);

CREATE TRIGGER support_transfer_identity BEFORE UPDATE ON support_transfers
WHEN NEW.tenant_id IS NOT OLD.tenant_id OR NEW.transfer_id IS NOT OLD.transfer_id OR NEW.artifact_id IS NOT OLD.artifact_id
 OR NEW.device_id IS NOT OLD.device_id OR NEW.case_id IS NOT OLD.case_id OR NEW.installation_id IS NOT OLD.installation_id OR NEW.environment IS NOT OLD.environment
 OR NEW.binding IS NOT OLD.binding OR NEW.intent_hash IS NOT OLD.intent_hash OR NEW.propose_hash IS NOT OLD.propose_hash OR NEW.max_bytes IS NOT OLD.max_bytes
 OR NEW.issued_at IS NOT OLD.issued_at OR NEW.expires_at IS NOT OLD.expires_at OR NEW.content_expires_at IS NOT OLD.content_expires_at OR NEW.created_at IS NOT OLD.created_at
 OR (OLD.approval_id IS NOT NULL AND NEW.approval_id IS NOT OLD.approval_id)
 OR (OLD.approval_hash IS NOT NULL AND NEW.approval_hash IS NOT OLD.approval_hash)
 OR (OLD.approver_issuer IS NOT NULL AND NEW.approver_issuer IS NOT OLD.approver_issuer)
 OR (OLD.approver_subject IS NOT NULL AND NEW.approver_subject IS NOT OLD.approver_subject)
 OR (OLD.approved_by IS NOT NULL AND NEW.approved_by IS NOT OLD.approved_by)
 OR (OLD.request_hash IS NOT NULL AND NEW.request_hash IS NOT OLD.request_hash)
 OR (OLD.signed_request IS NOT NULL AND NEW.signed_request IS NOT OLD.signed_request)
 OR (OLD.envelope IS NOT NULL AND NEW.envelope IS NOT OLD.envelope)
 OR (OLD.sha256 IS NOT NULL AND NEW.sha256 IS NOT OLD.sha256) OR (OLD.size IS NOT NULL AND NEW.size IS NOT OLD.size)
 OR (OLD.object_key IS NOT NULL AND NEW.object_key IS NOT OLD.object_key)
 OR (OLD.object_version IS NOT NULL AND NEW.object_version IS NOT OLD.object_version)
 OR (OLD.manifest_hash IS NOT NULL AND NEW.manifest_hash IS NOT OLD.manifest_hash)
 OR (OLD.local_receipt_id IS NOT NULL AND NEW.local_receipt_id IS NOT OLD.local_receipt_id)
 OR (OLD.prepare_hash IS NOT NULL AND NEW.prepare_hash IS NOT OLD.prepare_hash)
 OR (OLD.put_attempt_id IS NOT NULL AND NEW.put_attempt_id IS NOT OLD.put_attempt_id)
 OR (NEW.content_source IS NOT NULL AND NEW.content_source IS NOT OLD.content_source)
 OR (OLD.prepared_at IS NOT NULL AND NEW.prepared_at IS NOT OLD.prepared_at)
 OR (OLD.available_at IS NOT NULL AND NEW.available_at IS NOT OLD.available_at)
 OR (OLD.cleanup_started_at IS NOT NULL AND NEW.cleanup_started_at IS NOT OLD.cleanup_started_at)
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_IDENTITY'); END;
CREATE TRIGGER support_transfer_state BEFORE UPDATE ON support_transfers
WHEN NEW.revision<OLD.revision OR NEW.attempts_used<OLD.attempts_used OR NEW.updated_at<OLD.updated_at
 OR (OLD.deny_reason!='none' AND NEW.deny_reason IS NOT OLD.deny_reason)
 OR (OLD.state='deleted' AND NEW.state!='deleted')
 OR (OLD.last_checked_at IS NOT NULL AND (NEW.last_checked_at IS NULL OR NEW.last_checked_at<OLD.last_checked_at))
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_STATE'); END;
-- Reject replacement as well as ordinary deletion: an old object key/ID stays reserved.
CREATE TRIGGER support_transfer_no_replace BEFORE INSERT ON support_transfers
WHEN EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=NEW.tenant_id AND (transfer_id=NEW.transfer_id OR artifact_id=NEW.artifact_id))
 OR (NEW.object_key IS NOT NULL AND EXISTS(SELECT 1 FROM support_transfers WHERE object_key=NEW.object_key))
 OR (NEW.approval_id IS NOT NULL AND EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=NEW.tenant_id AND approval_id=NEW.approval_id))
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_ID_REUSE'); END;
CREATE TRIGGER support_transfer_no_delete BEFORE DELETE ON support_transfers
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_TOMBSTONE'); END;

CREATE TRIGGER support_transfer_action_no_update BEFORE UPDATE ON support_transfer_actions
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_ACTION_IMMUTABLE'); END;
CREATE TRIGGER support_transfer_action_no_delete BEFORE DELETE ON support_transfer_actions
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_ACTION_IMMUTABLE'); END;
CREATE TRIGGER support_transfer_action_no_replace BEFORE INSERT ON support_transfer_actions
WHEN EXISTS(SELECT 1 FROM support_transfer_actions WHERE tenant_id=NEW.tenant_id AND kind=NEW.kind AND action_id=NEW.action_id)
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_ACTION_ID_REUSE'); END;

CREATE TRIGGER support_transfer_attempt_identity BEFORE UPDATE ON support_transfer_attempts
WHEN NEW.tenant_id IS NOT OLD.tenant_id OR NEW.attempt_id IS NOT OLD.attempt_id OR NEW.transfer_id IS NOT OLD.transfer_id OR NEW.ordinal IS NOT OLD.ordinal
 OR NEW.owner_token IS NOT OLD.owner_token OR NEW.receive_expires_at IS NOT OLD.receive_expires_at OR NEW.created_at IS NOT OLD.created_at
 OR (OLD.put_started_at IS NOT NULL AND NEW.put_started_at IS NOT OLD.put_started_at)
 OR (OLD.receive_state!='active' AND NEW.receive_state IS NOT OLD.receive_state) OR NEW.updated_at<OLD.updated_at
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_ATTEMPT_IDENTITY'); END;
CREATE TRIGGER support_transfer_attempt_scope BEFORE INSERT ON support_transfer_attempts
WHEN NOT EXISTS(SELECT 1 FROM support_transfers WHERE tenant_id=NEW.tenant_id AND transfer_id=NEW.transfer_id
 AND NEW.created_at>=created_at AND NEW.receive_expires_at<=expires_at)
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_ATTEMPT_SCOPE'); END;
CREATE TRIGGER support_transfer_attempt_no_replace BEFORE INSERT ON support_transfer_attempts
WHEN EXISTS(SELECT 1 FROM support_transfer_attempts WHERE tenant_id=NEW.tenant_id AND (attempt_id=NEW.attempt_id OR (transfer_id=NEW.transfer_id AND ordinal=NEW.ordinal)))
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_ATTEMPT_ID_REUSE'); END;
CREATE TRIGGER support_transfer_attempt_no_delete BEFORE DELETE ON support_transfer_attempts
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_ATTEMPT_IMMUTABLE'); END;

CREATE TRIGGER support_transfer_io_identity BEFORE UPDATE ON support_transfer_io
WHEN NEW.tenant_id IS NOT OLD.tenant_id OR NEW.io_id IS NOT OLD.io_id OR NEW.transfer_id IS NOT OLD.transfer_id OR NEW.attempt_id IS NOT OLD.attempt_id
 OR NEW.kind IS NOT OLD.kind OR NEW.created_at IS NOT OLD.created_at
 OR (OLD.object_version IS NOT NULL AND NEW.object_version IS NOT OLD.object_version)
 OR (OLD.state='unknown' AND NEW.state='intent')
 OR (OLD.state NOT IN ('intent','not_sent') AND NEW.state='not_sent')
 OR (OLD.state IN ('stored','exists','not_sent','delete_returned') AND (NEW.state IS NOT OLD.state OR NEW.object_version IS NOT OLD.object_version OR NEW.code IS NOT OLD.code OR NEW.ended_at IS NOT OLD.ended_at))
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_IO_IDENTITY'); END;
CREATE TRIGGER support_transfer_io_no_replace BEFORE INSERT ON support_transfer_io
WHEN EXISTS(SELECT 1 FROM support_transfer_io WHERE tenant_id=NEW.tenant_id AND io_id=NEW.io_id)
 OR (NEW.kind='put' AND EXISTS(SELECT 1 FROM support_transfer_io WHERE tenant_id=NEW.tenant_id AND transfer_id=NEW.transfer_id AND kind='put'))
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_IO_ID_REUSE'); END;
CREATE TRIGGER support_transfer_io_no_delete BEFORE DELETE ON support_transfer_io
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_IO_IMMUTABLE'); END;

-- Runtime releases a slot with the original full owner tuple. There is deliberately
-- no clock-based deletion: expiry does not prove that a writer stopped.
CREATE TRIGGER support_transfer_slot_identity BEFORE UPDATE ON support_transfer_slots
WHEN NEW.tenant_id IS NOT OLD.tenant_id OR NEW.device_id IS NOT OLD.device_id OR NEW.transfer_id IS NOT OLD.transfer_id
 OR NEW.attempt_id IS NOT OLD.attempt_id OR NEW.acquired_at IS NOT OLD.acquired_at OR NEW.updated_at<OLD.updated_at
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_SLOT_IDENTITY'); END;
CREATE TRIGGER support_transfer_slot_no_replace BEFORE INSERT ON support_transfer_slots
WHEN EXISTS(SELECT 1 FROM support_transfer_slots WHERE tenant_id=NEW.tenant_id AND device_id=NEW.device_id)
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_SLOT_OCCUPIED'); END;

CREATE TRIGGER support_transfer_authority_receipt_no_update BEFORE UPDATE ON support_transfer_authority_receipts
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_AUTHORITY_RECEIPT_IMMUTABLE'); END;
CREATE TRIGGER support_transfer_authority_receipt_no_delete BEFORE DELETE ON support_transfer_authority_receipts
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_AUTHORITY_RECEIPT_IMMUTABLE'); END;
CREATE TRIGGER support_transfer_authority_receipt_no_replace BEFORE INSERT ON support_transfer_authority_receipts
WHEN EXISTS(SELECT 1 FROM support_transfer_authority_receipts WHERE approval_id=NEW.approval_id OR (realm_epoch=NEW.realm_epoch AND policy_revision=NEW.policy_revision))
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_AUTHORITY_RECEIPT_ID_REUSE'); END;
CREATE TRIGGER support_transfer_orphan_identity BEFORE UPDATE ON support_transfer_orphans
WHEN NEW.object_key IS NOT OLD.object_key OR NEW.realm_epoch IS NOT OLD.realm_epoch OR NEW.first_seen_at IS NOT OLD.first_seen_at OR NEW.last_checked_at<OLD.last_checked_at
BEGIN SELECT RAISE(ABORT,'SUPPORT_TRANSFER_ORPHAN_IDENTITY'); END;
