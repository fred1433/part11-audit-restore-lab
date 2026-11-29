-- Common start of every test file: one transaction, rolled back at the end of the file.
BEGIN;
-- :impl selects the implementation under test in the false-alarm scenarios (fixed | naive).
\getenv impl LAB_IMPL
\if :{?impl}
\else
  \set impl fixed
\endif
