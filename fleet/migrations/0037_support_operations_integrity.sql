-- support_operations・support_case_requests・support_device_requests に
-- 0013(restart)/0017(config)と同型の防御深度トリガを揃える。
-- これまで状態遷移とリプレイ表の不変性はアプリ側CASのみに依存していた。
CREATE TRIGGER support_operations_identity BEFORE UPDATE ON support_operations
WHEN NEW.tenant_id IS NOT OLD.tenant_id OR NEW.operation_id IS NOT OLD.operation_id OR NEW.case_id IS NOT OLD.case_id
 OR NEW.installation_id IS NOT OLD.installation_id OR NEW.environment IS NOT OLD.environment OR NEW.device_id IS NOT OLD.device_id
 OR NEW.request_hash IS NOT OLD.request_hash OR NEW.requested_by IS NOT OLD.requested_by
 OR NEW.requester_issuer IS NOT OLD.requester_issuer OR NEW.requester_subject IS NOT OLD.requester_subject
 OR NEW.intent IS NOT OLD.intent OR NEW.intent_hash IS NOT OLD.intent_hash OR NEW.created_at IS NOT OLD.created_at OR NEW.expires_at IS NOT OLD.expires_at
 OR (OLD.approval_id IS NOT NULL AND NEW.approval_id IS NOT OLD.approval_id)
 OR (OLD.approval_request_hash IS NOT NULL AND NEW.approval_request_hash IS NOT OLD.approval_request_hash)
 OR (OLD.approval_hash IS NOT NULL AND NEW.approval_hash IS NOT OLD.approval_hash)
 OR (OLD.approval IS NOT NULL AND NEW.approval IS NOT OLD.approval)
 OR (OLD.approver_issuer IS NOT NULL AND NEW.approver_issuer IS NOT OLD.approver_issuer)
 OR (OLD.approver_subject IS NOT NULL AND NEW.approver_subject IS NOT OLD.approver_subject)
 OR (OLD.payload IS NOT NULL AND NEW.payload IS NOT OLD.payload)
 OR (OLD.payload_hash IS NOT NULL AND NEW.payload_hash IS NOT OLD.payload_hash)
 OR (OLD.envelope IS NOT NULL AND NEW.envelope IS NOT OLD.envelope)
 OR (OLD.receipt_id IS NOT NULL AND NEW.receipt_id IS NOT OLD.receipt_id)
 OR (OLD.admission_id IS NOT NULL AND NEW.admission_id IS NOT OLD.admission_id)
 OR (OLD.owner_generation IS NOT NULL AND NEW.owner_generation IS NOT OLD.owner_generation)
 OR (OLD.grant_request_id IS NOT NULL AND NEW.grant_request_id IS NOT OLD.grant_request_id)
 OR (OLD.grant_id IS NOT NULL AND NEW.grant_id IS NOT OLD.grant_id)
 OR (OLD.grant_envelope IS NOT NULL AND NEW.grant_envelope IS NOT OLD.grant_envelope)
 OR (OLD.grant_expires_at IS NOT NULL AND NEW.grant_expires_at IS NOT OLD.grant_expires_at)
BEGIN SELECT RAISE(ABORT,'SUPPORT_OPERATION_IDENTITY'); END;
CREATE TRIGGER support_operations_state BEFORE UPDATE ON support_operations
WHEN NEW.state_revision<OLD.state_revision OR (OLD.observed_at IS NOT NULL AND (NEW.observed_at IS NULL OR NEW.observed_at<OLD.observed_at))
 OR (OLD.grant_id IS NOT NULL AND NEW.state NOT IN ('grant_consumed','running','unknown','succeeded','failed'))
 OR (OLD.state IN ('succeeded','failed','canceled','expired','denied') AND NEW.state IS NOT OLD.state)
 OR (OLD.state='unknown' AND NEW.state NOT IN ('unknown','succeeded','failed'))
BEGIN SELECT RAISE(ABORT,'SUPPORT_OPERATION_STATE'); END;
-- リプレイ表は一度保存した応答を書き換えない(unknown→running禁止相当の
-- CAS不備を含め、アプリ側ミスの影響をDB層で止める)。
CREATE TRIGGER support_case_requests_immutable BEFORE UPDATE ON support_case_requests
WHEN NEW.tenant_id IS NOT OLD.tenant_id
BEGIN SELECT RAISE(ABORT,'SUPPORT_REQUEST_IMMUTABLE'); END;
CREATE TRIGGER support_case_requests_tombstone BEFORE DELETE ON support_case_requests
BEGIN SELECT RAISE(ABORT,'SUPPORT_REQUEST_RETAINED'); END;
CREATE TRIGGER support_device_requests_immutable BEFORE UPDATE ON support_device_requests
WHEN NEW.tenant_id IS NOT OLD.tenant_id
BEGIN SELECT RAISE(ABORT,'SUPPORT_REQUEST_IMMUTABLE'); END;
CREATE TRIGGER support_device_requests_tombstone BEFORE DELETE ON support_device_requests
BEGIN SELECT RAISE(ABORT,'SUPPORT_REQUEST_RETAINED'); END;
