SET LOCAL lock_timeout = '5s';

-- NULL identifies legacy plans, which remain readable but cannot settle.
ALTER TABLE artifact_transfers
    ADD COLUMN frozen_conditions jsonb CHECK (jsonb_typeof(frozen_conditions) = 'object');

-- A tree is written together with its receipt and replaced only on takeover.
ALTER TABLE artifact_transfer_targets
    ADD COLUMN prepared_tree jsonb CHECK (
        prepared_tree IS NULL OR (
            jsonb_typeof(prepared_tree) = 'object' AND receipt IS NOT NULL
            AND jsonb_typeof(receipt->'attempt') IS NOT DISTINCT FROM 'number'
            AND prepared_tree->'attempt' IS NOT DISTINCT FROM receipt->'attempt'
            AND prepared_tree->'transfer_id' IS NOT DISTINCT FROM to_jsonb(transfer_id)
        )
    );
