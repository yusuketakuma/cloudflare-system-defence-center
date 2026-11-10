-- finalizeがPublishPlan.requestへ束縛するため、reservation時のBuildRequest正本bytesを保持する。
-- request_hashはhashAutoV3('publication-request', request)で照合し、改竄・すり替えを拒否する。
ALTER TABLE mcs_auto_publications ADD COLUMN request_raw TEXT
 CHECK(request_raw IS NULL OR (json_valid(request_raw) AND json_type(request_raw)='object' AND length(CAST(request_raw AS BLOB))<=16384));
