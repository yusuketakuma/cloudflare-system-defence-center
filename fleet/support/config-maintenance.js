import { HttpError } from '../../src/security.js';

const PREGRANT="('proposed','approved','queued','locally_admitted')";
const table='support_config_operations';
const expired=`expires_at<=$TIME OR effect_expires_at<=$TIME OR (payload IS NOT NULL AND json_extract(payload,'$.expires_at')<=$TIME) OR EXISTS(SELECT 1 FROM support_cases c
  WHERE c.tenant_id=${table}.tenant_id AND c.case_id=${table}.case_id AND c.expires_at<=$TIME)`;
const changed=`NOT EXISTS(SELECT 1 FROM support_config_authority a WHERE a.singleton=1
    AND a.realm_epoch=${table}.realm_epoch AND a.policy_revision=${table}.config_authority_revision AND a.policy_hash=${table}.config_authority_hash)
  OR NOT EXISTS(SELECT 1 FROM realm_settings r WHERE r.realm_id=1 AND r.initialized=1 AND r.quarantine=0 AND r.realm_epoch=${table}.realm_epoch)
  OR NOT EXISTS(SELECT 1 FROM support_cases c WHERE c.tenant_id=${table}.tenant_id AND c.case_id=${table}.case_id
    AND c.device_id=${table}.device_id AND c.installation_id=${table}.installation_id AND c.environment=${table}.environment
    AND c.state='open' AND c.case_epoch=${table}.case_epoch AND c.device_epoch=${table}.device_epoch
    AND c.policy_epoch=${table}.policy_epoch AND c.realm_epoch=${table}.realm_epoch AND c.expires_at>$TIME)
  OR NOT EXISTS(SELECT 1 FROM support_case_consents c WHERE c.tenant_id=${table}.tenant_id AND c.case_id=${table}.case_id
    AND c.device_id=${table}.device_id AND c.installation_id=${table}.installation_id AND c.environment=${table}.environment
    AND c.case_epoch=${table}.case_epoch AND c.local_consent_epoch=${table}.local_consent_epoch
    AND c.policy_epoch=${table}.policy_epoch AND c.realm_epoch=${table}.realm_epoch AND c.revoked_at IS NULL AND c.not_before<=$TIME AND c.expires_at>$TIME)`;

/** No effect is settled here. Only proven pregrant reservations can be released. */
export function configRetentionWrites(s,{mode='expire'}={}) {
  if(!['expire','stop','destroy'].includes(mode))throw new HttpError(400,'SUPPORT_INVALID_CONFIG_CONTRACT');
  const denied=mode==='expire'?`(${expired}) OR (${changed})`:'1=1';
  return [
    [`UPDATE support_config_operations SET state=${mode==='expire'?`CASE WHEN ${expired} THEN 'expired' ELSE 'canceled' END`:"'canceled'"},
      slot_held=0,updated_at=MAX(updated_at,$TIME) WHERE tenant_id=? AND grant_id IS NULL AND state IN ${PREGRANT}
      AND (${denied}) AND $COMMIT`,[s.tenant]],
    [`UPDATE support_config_operations SET cleanup_requested=1,updated_at=MAX(updated_at,$TIME)
      WHERE tenant_id=? AND grant_id IS NOT NULL AND cleanup_requested=0 AND (${denied}) AND $COMMIT`,[s.tenant]],
  ];
}

/** A tenant cannot be declared destroyed while an effect or its causal proof is unresolved.
 * Keep operation/receipt/lineage metadata; ciphertext destruction is a separate lifecycle step.
 * This same guard must protect the final destruction CAS, not just a prior SELECT. */
export function configDestructionGuard(s) {
  return {sql:`NOT EXISTS(SELECT 1 FROM support_config_integrity_holds WHERE tenant_id=?)
    AND NOT EXISTS(SELECT 1 FROM support_config_operations o WHERE o.tenant_id=? AND (o.slot_held!=0 OR
      (o.grant_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM support_config_reports r
        JOIN support_config_admissions n ON n.tenant_id=r.tenant_id AND n.operation_id=r.operation_id
        WHERE r.tenant_id=o.tenant_id AND r.device_id=o.device_id AND r.operation_id=o.operation_id AND r.case_id=o.case_id
        AND r.report_id=o.terminal_report_id AND r.report_id=o.forward_report_id AND r.outcome_hash=o.forward_report_hash
        AND r.disposition='advanced' AND r.state=o.state AND r.terminal_kind=CASE o.state WHEN 'failed' THEN 'apply_failed_prewrite' ELSE o.state END
        AND o.state IN ('failed','restored','restore_conflict') AND r.receipt_id=o.receipt_id AND r.admission_id=o.admission_id
        AND r.admission_hash=n.admission_hash AND r.grant_id=o.grant_id AND r.grant_hash=o.grant_hash AND r.owner_generation=o.owner_generation
        AND n.admission_id=o.admission_id AND n.receipt_id=o.receipt_id AND n.payload_hash=o.payload_hash AND n.owner_generation=o.owner_generation))))`,args:[s.tenant,s.tenant]};
}
