-- psql -v manifest_file=<path>: does the database still match the manifest (taken_at aside)?
\set m `cat :'manifest_file'`
SELECT (audit.manifest() - 'taken_at') = (:'m'::jsonb - 'taken_at');
