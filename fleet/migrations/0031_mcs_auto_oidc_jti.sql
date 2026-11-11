-- CEN09/PUB §7: GitHub OIDC jtiの冪等記録。同じJWTの再提示は同じ操作/body hashに
-- だけ冪等応答し、別requestの権限に使わせない。token TTL以上保持するため
-- expires_atはtoken exp+余裕で記録し、期限切れ行はbroker commit内で掃除する。
CREATE TABLE mcs_auto_oidc_jti (
  jti TEXT PRIMARY KEY CHECK(length(jti) BETWEEN 1 AND 256),
  publisher_identity TEXT NOT NULL CHECK(length(publisher_identity)=64 AND publisher_identity NOT GLOB '*[^0-9a-f]*'),
  operation TEXT NOT NULL CHECK(length(operation) BETWEEN 1 AND 64),
  request_hash TEXT NOT NULL CHECK(length(request_hash)=64 AND request_hash NOT GLOB '*[^0-9a-f]*'),
  created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0),
  expires_at INTEGER NOT NULL CHECK(typeof(expires_at)='integer' AND expires_at>=0)
);
CREATE INDEX mcs_auto_oidc_jti_expires ON mcs_auto_oidc_jti(expires_at);
