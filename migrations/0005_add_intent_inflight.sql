-- 終端後に再計画されたleaseは同じlease_idを再利用する。ADD receiptの一意制約は
-- 「leaseあたり常に1件」ではなく「同時にin-flightなのは1件」に絞り直す。
DROP INDEX one_add_intent;
CREATE UNIQUE INDEX one_add_intent ON mutation_receipts(lease_id) WHERE kind = 'ADD' AND state IN ('dispatching', 'submitted', 'outcome_unknown');
