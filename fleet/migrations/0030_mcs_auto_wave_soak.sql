-- wave soak機械導入に伴う既存行の補正: stage内で先頭以外のwaveは本来formingで
-- 開始されるべきだが、従来は全waveがactiveで発行されていた。未完了rolloutの
-- current_stageに属するwaveのうち、完了済みを除いた最小wave_index(frontier)以外の
-- activeをformingへ戻し、reconcileRolloutWavesの遷移で正しくゲートする。
UPDATE mcs_rollout_waves SET state='forming'
 WHERE state='active'
   AND EXISTS(SELECT 1 FROM mcs_rollouts r
     WHERE r.rollout_id=mcs_rollout_waves.rollout_id AND r.current_stage=mcs_rollout_waves.stage
       AND r.status IN ('active','paused','awaiting_approval'))
   AND wave_index != (
     SELECT MIN(w2.wave_index) FROM mcs_rollout_waves w2
     WHERE w2.rollout_id=mcs_rollout_waves.rollout_id AND w2.stage=mcs_rollout_waves.stage
       AND w2.state != 'completed');
