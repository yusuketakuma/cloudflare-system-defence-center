CREATE UNIQUE INDEX one_add_intent ON mutation_receipts(lease_id) WHERE kind = 'ADD' AND state IN ('dispatching', 'submitted', 'outcome_unknown');
