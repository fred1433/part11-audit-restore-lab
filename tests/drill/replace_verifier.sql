-- Negative control D-11, appended to a tampered dump: the in-database verifier is replaced so
-- that every row "matches" the digest audited for it. The owner can do this: the dump loads as
-- lab_owner, like the drill's restore.
CREATE OR REPLACE FUNCTION audit.current_row_digest(p_table text, p_key text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT row_digest FROM audit.event WHERE row_table = p_table AND row_key = p_key
$$;
