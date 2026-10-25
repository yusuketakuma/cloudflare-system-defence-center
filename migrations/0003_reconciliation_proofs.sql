ALTER TABLE leases ADD COLUMN remove_requested INTEGER NOT NULL DEFAULT 0 CHECK(remove_requested IN (0,1));
ALTER TABLE leases ADD COLUMN absence_proof TEXT;
