-- ROL04: 同streamの未終結rolloutは 'active' だけでなく stage承認待ち(awaiting_approval)・
-- pause中(paused)・cancel終結待ち(cancelling)の間も後続rolloutのactivateを塞ぐ。
-- status='active' のみを対象とした旧indexでは、awaiting_approval中に後続を有効化でき、
-- 旧rolloutがadvanceでactiveへ戻る際に一意違反でstuckしていた。
DROP INDEX IF EXISTS mcs_rollouts_active_scope;
CREATE UNIQUE INDEX mcs_rollouts_active_scope ON mcs_rollouts(product,trust_domain,environment,stream_id)
  WHERE status IN ('active','awaiting_approval','paused','cancelling');
