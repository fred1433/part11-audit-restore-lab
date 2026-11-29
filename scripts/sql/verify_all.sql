-- psql -v manifest_file=<path>: verify every chain and table count against the external manifest.
\set m `cat :'manifest_file'`
SELECT chain_id, outcome, detail FROM audit.verify_all(:'m'::jsonb) ORDER BY 1;
