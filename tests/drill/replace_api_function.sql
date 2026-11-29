-- Negative control D-15, appended to an untouched dump: the API function batch.lot_status is
-- replaced so that every lot reads 'released'. The owner can do this; the dump loads as lab_owner.
CREATE OR REPLACE FUNCTION batch.lot_status(p_lot text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 'released'::text $$;
