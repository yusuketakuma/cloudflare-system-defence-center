-- mcs-auto v3: enrollmentへ登録profile実体を保持する。profile_sha256は不変の照合値、
-- profile_rawはProfile契約のcanonical JSON。登録経路はprovision統合側が所有する。
ALTER TABLE mcs_auto_enrollments ADD COLUMN profile_raw TEXT
 CHECK(profile_raw IS NULL OR (json_valid(profile_raw) AND json_type(profile_raw)='object' AND length(CAST(profile_raw AS BLOB))<=8192));
