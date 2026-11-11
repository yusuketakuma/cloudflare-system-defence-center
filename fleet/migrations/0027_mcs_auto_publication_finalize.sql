-- mcs-auto v3 永続化(第4群): publication finalizeの冪等receipt。
-- finalize_request_hashはcanonical(PublicationFinalizeRequest)のH(kind)で、
-- 同一retryへ保存済みSignedEnvelopeを返し、異bytesを409で拒否する根拠。
-- finalize_response_rawは署名済みenvelopeのcanonical JSON(上限64KiB)。
ALTER TABLE mcs_auto_publications ADD COLUMN finalize_request_hash TEXT
 CHECK(finalize_request_hash IS NULL OR (length(finalize_request_hash)=64 AND finalize_request_hash NOT GLOB '*[^0-9a-f]*'));
ALTER TABLE mcs_auto_publications ADD COLUMN finalize_response_raw TEXT
 CHECK(finalize_response_raw IS NULL OR (json_valid(finalize_response_raw) AND json_type(finalize_response_raw)='object'
   AND length(CAST(finalize_response_raw AS BLOB))<=65536));
-- finalizeが中央生成した4metadata assetのexact bytes。compatibility.jsonは署名済みenvelopeを含み
-- 再生成できないため、planのasset_set_sha256照合とpublish jobのbytes取得に備えて正本を保持する。
-- 全て.json契約なのでUTF-8 textとして保存する(各1MiB以下)。
CREATE TABLE mcs_auto_publication_assets (
 publication_id TEXT NOT NULL REFERENCES mcs_auto_publications(publication_id),
 asset_name TEXT NOT NULL CHECK(asset_name IN ('release-core.json','release-attestation.initial.json','compatibility.json','release-acceptance.json')),
 object_sha256 TEXT NOT NULL CHECK(length(object_sha256)=64 AND object_sha256 NOT GLOB '*[^0-9a-f]*'),
 size INTEGER NOT NULL CHECK(typeof(size)='integer' AND size>=1 AND size<=1048576),
 bytes TEXT NOT NULL CHECK(length(CAST(bytes AS BLOB))<=1048576),
 PRIMARY KEY(publication_id,asset_name)
);
