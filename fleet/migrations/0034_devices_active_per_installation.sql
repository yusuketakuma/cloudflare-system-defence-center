-- 複数Mac tenant対応: tenantあたりのactive device制約をinstallation単位へ変更する。
-- 仕様(07_CSDC_BACKEND.md/08_STAGED_ROLLOUT.md)は一tenantの複数Mac(profile別canary→
-- tenant内直列)を要求する。1つのinstallation(Mac設置)あたりactive device 1台の
-- 不変条件は維持し、同一installation内の二重activeは引き続き拒否する。
DROP INDEX one_active_device;
CREATE UNIQUE INDEX one_active_device_per_installation ON devices(tenant_id,installation_id) WHERE state='active';
