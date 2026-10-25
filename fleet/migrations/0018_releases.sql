-- R5a central only. No anchor, Trust or attestation is seeded and every row is append-only.
-- Signature, freshness and current admin/device authority belong to the authenticated handler;
-- these guards keep the stored chain sequential even against an older or faulty writer.
CREATE TABLE release_trust_versions (
 product TEXT NOT NULL, trust_domain TEXT NOT NULL, environment TEXT NOT NULL, stream_id TEXT NOT NULL,
 root_version INTEGER NOT NULL CHECK(typeof(root_version)='integer' AND root_version>=1),
 trust_digest TEXT NOT NULL CHECK(length(trust_digest)=64 AND trust_digest NOT GLOB '*[^0-9a-f]*'),
 previous_trust_digest TEXT CHECK(previous_trust_digest IS NULL OR (length(previous_trust_digest)=64 AND previous_trust_digest NOT GLOB '*[^0-9a-f]*')),
 metadata_epoch INTEGER NOT NULL CHECK(typeof(metadata_epoch)='integer' AND metadata_epoch>=1),
 not_before INTEGER NOT NULL CHECK(typeof(not_before)='integer'), expires_at INTEGER NOT NULL CHECK(typeof(expires_at)='integer' AND expires_at>not_before),
 trust TEXT NOT NULL CHECK(json_valid(trust) AND json_type(trust)='object' AND length(CAST(trust AS BLOB))<=8192),
 proof TEXT NOT NULL CHECK(json_valid(proof) AND json_type(proof)='array' AND length(CAST(proof AS BLOB))<=98304),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
 PRIMARY KEY(product,trust_domain,environment,stream_id,root_version), UNIQUE(trust_digest),
 UNIQUE(product,trust_domain,environment,stream_id,trust_digest),
 CHECK((root_version=1)=(previous_trust_digest IS NULL)),
 CHECK(COALESCE(json_extract(trust,'$.product')=product AND json_extract(trust,'$.trust_domain')=trust_domain
  AND json_extract(trust,'$.environment')=environment AND json_extract(trust,'$.stream_id')=stream_id
  AND json_extract(trust,'$.root_version')=root_version AND json_extract(trust,'$.metadata_epoch')=metadata_epoch
  AND json_extract(trust,'$.not_before')=not_before AND json_extract(trust,'$.expires_at')=expires_at
  AND json_extract(trust,'$.previous_trust_digest') IS previous_trust_digest,0))
);
CREATE TRIGGER release_trust_versions_sequential BEFORE INSERT ON release_trust_versions
WHEN NOT ((NEW.root_version=1 AND NOT EXISTS(SELECT 1 FROM release_trust_versions v WHERE v.product=NEW.product AND v.trust_domain=NEW.trust_domain AND v.environment=NEW.environment AND v.stream_id=NEW.stream_id))
 OR EXISTS(SELECT 1 FROM release_trust_versions v WHERE v.product=NEW.product AND v.trust_domain=NEW.trust_domain AND v.environment=NEW.environment AND v.stream_id=NEW.stream_id
  AND v.root_version=NEW.root_version-1 AND v.trust_digest=NEW.previous_trust_digest))
BEGIN SELECT RAISE(ABORT,'RELEASE_TRUST_SEQUENCE'); END;
CREATE TRIGGER release_trust_versions_no_update BEFORE UPDATE ON release_trust_versions BEGIN SELECT RAISE(ABORT,'RELEASE_IMMUTABLE'); END;
CREATE TRIGGER release_trust_versions_no_delete BEFORE DELETE ON release_trust_versions BEGIN SELECT RAISE(ABORT,'RELEASE_IMMUTABLE'); END;

CREATE TABLE release_trust_current (
 product TEXT NOT NULL, trust_domain TEXT NOT NULL, environment TEXT NOT NULL, stream_id TEXT NOT NULL,
 root_version INTEGER NOT NULL CHECK(typeof(root_version)='integer' AND root_version>=1),
 trust_digest TEXT NOT NULL, metadata_epoch INTEGER NOT NULL CHECK(typeof(metadata_epoch)='integer' AND metadata_epoch>=1),
 updated_at INTEGER NOT NULL CHECK(typeof(updated_at)='integer' AND updated_at>=0),
 PRIMARY KEY(product,trust_domain,environment,stream_id),
 FOREIGN KEY(product,trust_domain,environment,stream_id,root_version) REFERENCES release_trust_versions(product,trust_domain,environment,stream_id,root_version)
);
CREATE TRIGGER release_trust_current_first BEFORE INSERT ON release_trust_current
WHEN NOT (NEW.root_version=1 AND EXISTS(SELECT 1 FROM release_trust_versions v WHERE v.product=NEW.product AND v.trust_domain=NEW.trust_domain AND v.environment=NEW.environment
 AND v.stream_id=NEW.stream_id AND v.root_version=1 AND v.trust_digest=NEW.trust_digest AND v.metadata_epoch=NEW.metadata_epoch))
BEGIN SELECT RAISE(ABORT,'RELEASE_TRUST_SEQUENCE'); END;
-- One step per UPDATE: a 32-step adoption issues 32 consecutive UPDATEs in the same batch.
CREATE TRIGGER release_trust_current_advance BEFORE UPDATE ON release_trust_current
WHEN NOT (NEW.product=OLD.product AND NEW.trust_domain=OLD.trust_domain AND NEW.environment=OLD.environment AND NEW.stream_id=OLD.stream_id
 AND NEW.root_version=OLD.root_version+1 AND EXISTS(SELECT 1 FROM release_trust_versions v WHERE v.product=NEW.product AND v.trust_domain=NEW.trust_domain
  AND v.environment=NEW.environment AND v.stream_id=NEW.stream_id AND v.root_version=NEW.root_version AND v.trust_digest=NEW.trust_digest
  AND v.metadata_epoch=NEW.metadata_epoch AND v.previous_trust_digest=OLD.trust_digest))
BEGIN SELECT RAISE(ABORT,'RELEASE_TRUST_SEQUENCE'); END;
-- Deleting the head and bootstrapping again would lower the floor.
CREATE TRIGGER release_trust_current_no_delete BEFORE DELETE ON release_trust_current BEGIN SELECT RAISE(ABORT,'RELEASE_IMMUTABLE'); END;

CREATE TABLE release_bindings (
 product TEXT NOT NULL, trust_domain TEXT NOT NULL, environment TEXT NOT NULL, stream_id TEXT NOT NULL,
 code_seq INTEGER NOT NULL CHECK(typeof(code_seq)='integer' AND code_seq>=1),
 release_id TEXT NOT NULL CHECK(length(release_id)=64 AND release_id NOT GLOB '*[^0-9a-f]*'),
 metadata_epoch INTEGER NOT NULL CHECK(typeof(metadata_epoch)='integer' AND metadata_epoch>=1),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
 PRIMARY KEY(product,trust_domain,environment,stream_id,code_seq)
);
CREATE TRIGGER release_bindings_no_update BEFORE UPDATE ON release_bindings BEGIN SELECT RAISE(ABORT,'RELEASE_IMMUTABLE'); END;
CREATE TRIGGER release_bindings_no_delete BEFORE DELETE ON release_bindings BEGIN SELECT RAISE(ABORT,'RELEASE_IMMUTABLE'); END;

CREATE TABLE release_attestations (
 manifest_digest TEXT NOT NULL CHECK(length(manifest_digest)=64 AND manifest_digest NOT GLOB '*[^0-9a-f]*'),
 trust_digest TEXT NOT NULL,
 product TEXT NOT NULL, trust_domain TEXT NOT NULL, environment TEXT NOT NULL, stream_id TEXT NOT NULL,
 code_seq INTEGER NOT NULL CHECK(typeof(code_seq)='integer' AND code_seq>=1), release_id TEXT NOT NULL,
 metadata_epoch INTEGER NOT NULL CHECK(typeof(metadata_epoch)='integer' AND metadata_epoch>=1),
 signer_kid TEXT NOT NULL CHECK(length(signer_kid)=64 AND signer_kid NOT GLOB '*[^0-9a-f]*'),
 issued_at INTEGER NOT NULL CHECK(typeof(issued_at)='integer'), not_before INTEGER NOT NULL CHECK(typeof(not_before)='integer'),
 expires_at INTEGER NOT NULL CHECK(typeof(expires_at)='integer' AND expires_at>not_before),
 signer_not_before INTEGER NOT NULL CHECK(typeof(signer_not_before)='integer'), signer_expires_at INTEGER NOT NULL CHECK(typeof(signer_expires_at)='integer'),
 attestation TEXT NOT NULL CHECK(json_valid(attestation) AND json_type(attestation)='object' AND length(CAST(attestation AS BLOB))<=16384),
 created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
 PRIMARY KEY(manifest_digest,trust_digest),
 FOREIGN KEY(product,trust_domain,environment,stream_id,code_seq) REFERENCES release_bindings(product,trust_domain,environment,stream_id,code_seq),
 FOREIGN KEY(product,trust_domain,environment,stream_id,trust_digest) REFERENCES release_trust_versions(product,trust_domain,environment,stream_id,trust_digest),
 CHECK(json_extract(attestation,'$.kid')=signer_kid)
);
CREATE TRIGGER release_attestations_bound BEFORE INSERT ON release_attestations
WHEN NOT EXISTS(SELECT 1 FROM release_bindings b WHERE b.product=NEW.product AND b.trust_domain=NEW.trust_domain AND b.environment=NEW.environment
  AND b.stream_id=NEW.stream_id AND b.code_seq=NEW.code_seq AND b.release_id=NEW.release_id)
 OR NOT EXISTS(SELECT 1 FROM release_trust_versions v WHERE v.trust_digest=NEW.trust_digest AND v.metadata_epoch=NEW.metadata_epoch)
BEGIN SELECT RAISE(ABORT,'RELEASE_BINDING_CONFLICT'); END;
CREATE TRIGGER release_attestations_no_update BEFORE UPDATE ON release_attestations BEGIN SELECT RAISE(ABORT,'RELEASE_IMMUTABLE'); END;
CREATE TRIGGER release_attestations_no_delete BEFORE DELETE ON release_attestations BEGIN SELECT RAISE(ABORT,'RELEASE_IMMUTABLE'); END;
CREATE INDEX release_attestations_current ON release_attestations(product,trust_domain,environment,stream_id,trust_digest,code_seq DESC,issued_at DESC,manifest_digest);
