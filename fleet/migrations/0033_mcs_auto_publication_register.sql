-- C4 register: PublicationRegisterRequestの冪等照合鍵。
-- hashAutoV3('publication-register', request)を保持し、同一再送は保存済み
-- PublicationRecordを返し、異なるregister要求は409で拒否する。
ALTER TABLE mcs_auto_publication_records ADD COLUMN register_request_hash TEXT
 CHECK(register_request_hash IS NULL OR (length(register_request_hash)=64 AND register_request_hash NOT GLOB '*[^0-9a-f]*'));
