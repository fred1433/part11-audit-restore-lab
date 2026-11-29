-- Synthetic people and user IDs. Every name is invented; the passwords exist only for this lab.
-- Run as an administrator; rows are written as lab_owner (reference data, not batch records).
\set ON_ERROR_STOP 1
SET ROLE lab_owner;

INSERT INTO batch.person (person_id, printed_name, is_quality) VALUES
  ('P-OP1', 'Alex Moreno (synthetic)', false),
  ('P-OP2', 'Sam Patel (synthetic)', false),
  ('P-QA1', 'Robin Okafor (synthetic)', true),
  ('P-QA2', 'Dana Whitfield (synthetic)', true)
ON CONFLICT (person_id) DO NOTHING;

-- P-QA2 holds two user IDs: the release rule must compare persons, not accounts.
INSERT INTO batch.credential (user_id, person_id, secret_hash)
SELECT v.user_id, v.person_id, ext.crypt(v.pw, ext.gen_salt('bf', 8))
  FROM (VALUES ('op.moreno',      'P-OP1', 'synthetic-op1'),
               ('op.patel',       'P-OP2', 'synthetic-op2'),
               ('qa.okafor',      'P-QA1', 'synthetic-qa1'),
               ('qa.whitfield',   'P-QA2', 'synthetic-qa2'),
               ('qa.whitfield.2', 'P-QA2', 'synthetic-qa2b')) AS v (user_id, person_id, pw)
ON CONFLICT (user_id) DO NOTHING;

RESET ROLE;
