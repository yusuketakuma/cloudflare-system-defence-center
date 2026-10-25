CREATE TABLE provision_authority (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), realm_epoch TEXT NOT NULL,console_origin TEXT NOT NULL,
 policy_revision TEXT NOT NULL, policy_hash TEXT NOT NULL CHECK(length(policy_hash)=64), updated_at INTEGER NOT NULL
);
CREATE TABLE provision_authority_receipts (
 approval_id TEXT PRIMARY KEY, payload_hash TEXT NOT NULL, realm_epoch TEXT NOT NULL,
 policy_revision TEXT NOT NULL, policy_hash TEXT NOT NULL, accepted_at INTEGER NOT NULL,
 UNIQUE(realm_epoch,policy_revision)
);
CREATE TABLE provision_issuances (
 tenant_id TEXT NOT NULL, provision_id TEXT NOT NULL, installation_id TEXT NOT NULL, environment TEXT NOT NULL,
 root_id TEXT NOT NULL, profile_id TEXT NOT NULL CHECK(profile_id IN ('monitor','support','restart')),
 generation INTEGER NOT NULL CHECK(generation BETWEEN 1 AND 2147483647), previous_provision_id TEXT,
 enrollment_id TEXT NOT NULL, device_id TEXT, device_epoch INTEGER, claim_id TEXT,
 realm_epoch TEXT NOT NULL, policy_revision TEXT NOT NULL, policy_hash TEXT NOT NULL,
 request_hash TEXT NOT NULL CHECK(length(request_hash)=64), bundle_hash TEXT NOT NULL CHECK(length(bundle_hash)=64),
 bundle TEXT NOT NULL CHECK(length(bundle)<=16384 AND json_valid(bundle)),
 issued_at INTEGER NOT NULL, import_expires_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 CHECK(issued_at<import_expires_at AND import_expires_at<=expires_at),
 CHECK((profile_id='monitor' AND device_id IS NULL AND device_epoch IS NULL AND claim_id IS NULL) OR
       (profile_id!='monitor' AND device_id IS NOT NULL AND device_epoch IS NOT NULL AND claim_id IS NOT NULL)),
 PRIMARY KEY(tenant_id,provision_id),
 UNIQUE(tenant_id,installation_id,environment,root_id,profile_id,generation),
 FOREIGN KEY(tenant_id,installation_id,environment) REFERENCES installations(tenant_id,installation_id,environment),
 FOREIGN KEY(tenant_id,enrollment_id) REFERENCES enrollments(tenant_id,enrollment_id),
 FOREIGN KEY(tenant_id,device_id) REFERENCES devices(tenant_id,device_id)
);
CREATE TABLE provision_heads (
 tenant_id TEXT NOT NULL, installation_id TEXT NOT NULL, environment TEXT NOT NULL,root_id TEXT NOT NULL,
 profile_id TEXT NOT NULL CHECK(profile_id IN ('monitor','support','restart')),device_id TEXT,
 provision_id TEXT NOT NULL,generation INTEGER NOT NULL CHECK(generation BETWEEN 1 AND 2147483647),
 state TEXT NOT NULL CHECK(state IN ('active','revoked')),updated_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,installation_id,environment,root_id,profile_id),
 FOREIGN KEY(tenant_id,provision_id) REFERENCES provision_issuances(tenant_id,provision_id),
 FOREIGN KEY(tenant_id,installation_id,environment) REFERENCES installations(tenant_id,installation_id,environment)
);
CREATE UNIQUE INDEX provision_one_device_root ON provision_heads(tenant_id,device_id,profile_id) WHERE device_id IS NOT NULL AND state='active';
CREATE TABLE provision_acks (
 tenant_id TEXT NOT NULL,ack_id TEXT NOT NULL,provision_id TEXT NOT NULL,root_id TEXT NOT NULL,
 bundle_hash TEXT NOT NULL,local_receipt_id TEXT NOT NULL,device_id TEXT NOT NULL,claim_id TEXT NOT NULL,key_id TEXT NOT NULL,
 generation INTEGER NOT NULL,request_hash TEXT NOT NULL,result TEXT NOT NULL CHECK(json_valid(result)),
 accepted_at INTEGER NOT NULL,applied_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,ack_id),UNIQUE(tenant_id,provision_id,local_receipt_id),
 FOREIGN KEY(tenant_id,provision_id) REFERENCES provision_issuances(tenant_id,provision_id),
 FOREIGN KEY(tenant_id,device_id,key_id) REFERENCES device_credentials(tenant_id,device_id,key_id)
);
CREATE TABLE provision_revocations (
 tenant_id TEXT NOT NULL,revoke_id TEXT NOT NULL,provision_id TEXT NOT NULL,root_id TEXT NOT NULL,
 bundle_hash TEXT NOT NULL,generation INTEGER NOT NULL,request_hash TEXT NOT NULL,
 result TEXT NOT NULL CHECK(json_valid(result)),revoked_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,revoke_id),FOREIGN KEY(tenant_id,provision_id) REFERENCES provision_issuances(tenant_id,provision_id)
);
CREATE TRIGGER provision_issuances_no_update BEFORE UPDATE ON provision_issuances BEGIN SELECT RAISE(ABORT,'PROVISION_IMMUTABLE'); END;
CREATE TRIGGER provision_issuances_no_delete BEFORE DELETE ON provision_issuances BEGIN SELECT RAISE(ABORT,'PROVISION_IMMUTABLE'); END;
CREATE TRIGGER provision_acks_no_update BEFORE UPDATE ON provision_acks BEGIN SELECT RAISE(ABORT,'PROVISION_IMMUTABLE'); END;
CREATE TRIGGER provision_acks_no_delete BEFORE DELETE ON provision_acks BEGIN SELECT RAISE(ABORT,'PROVISION_IMMUTABLE'); END;
CREATE TRIGGER provision_revocations_no_update BEFORE UPDATE ON provision_revocations BEGIN SELECT RAISE(ABORT,'PROVISION_IMMUTABLE'); END;
CREATE TRIGGER provision_revocations_no_delete BEFORE DELETE ON provision_revocations BEGIN SELECT RAISE(ABORT,'PROVISION_IMMUTABLE'); END;
CREATE TRIGGER provision_authority_receipts_no_update BEFORE UPDATE ON provision_authority_receipts BEGIN SELECT RAISE(ABORT,'PROVISION_IMMUTABLE'); END;
CREATE TRIGGER provision_authority_receipts_no_delete BEFORE DELETE ON provision_authority_receipts BEGIN SELECT RAISE(ABORT,'PROVISION_IMMUTABLE'); END;
CREATE TRIGGER provision_heads_no_delete BEFORE DELETE ON provision_heads BEGIN SELECT RAISE(ABORT,'PROVISION_HEAD_REQUIRED'); END;
CREATE TRIGGER provision_head_insert BEFORE INSERT ON provision_heads WHEN NOT EXISTS(
 SELECT 1 FROM provision_issuances i WHERE i.tenant_id=NEW.tenant_id AND i.provision_id=NEW.provision_id
 AND i.installation_id=NEW.installation_id AND i.environment=NEW.environment AND i.root_id=NEW.root_id
 AND i.profile_id=NEW.profile_id AND i.generation=NEW.generation AND i.device_id IS NEW.device_id
) BEGIN SELECT RAISE(ABORT,'PROVISION_HEAD_BINDING'); END;
CREATE TRIGGER provision_head_update BEFORE UPDATE ON provision_heads WHEN
 NEW.tenant_id!=OLD.tenant_id OR NEW.installation_id!=OLD.installation_id OR NEW.environment!=OLD.environment
 OR NEW.root_id!=OLD.root_id OR NEW.profile_id!=OLD.profile_id OR NEW.device_id IS NOT OLD.device_id
 OR NEW.generation<=OLD.generation OR (NEW.state='revoked' AND NEW.provision_id!=OLD.provision_id)
 OR (NEW.state='active' AND (NEW.provision_id=OLD.provision_id OR NOT EXISTS(
 SELECT 1 FROM provision_issuances i WHERE i.tenant_id=NEW.tenant_id AND i.provision_id=NEW.provision_id
 AND i.installation_id=NEW.installation_id AND i.environment=NEW.environment AND i.root_id=NEW.root_id
 AND i.profile_id=NEW.profile_id AND i.generation=NEW.generation AND i.device_id IS NEW.device_id
 AND i.previous_provision_id=OLD.provision_id)))
 BEGIN SELECT RAISE(ABORT,'PROVISION_HEAD_MONOTONIC'); END;
