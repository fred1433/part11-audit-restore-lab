-- URS-07  Signing and recording need two identification components, a user ID and a password,
--         on every call. Simulated here: no identity provider is modelled.
\i tests/lib/begin.sql
SELECT plan(7);
\o /dev/null
SELECT lab_test.open_lot('T07-LOT');
\o

SELECT throws_ok($$SELECT lab_test.app('SELECT batch.record_entry(''op.moreno'', ''wrong-password'', ''T07-LOT'', ''WEIGH'', ''x'', NULL, 1, ''kg'', NULL)')$$,
  'LB002', NULL, 'a wrong password is refused');
SELECT throws_ok($$SELECT lab_test.app('SELECT batch.record_entry(''op.nobody'', ''synthetic-op1'', ''T07-LOT'', ''WEIGH'', ''x'', NULL, 1, ''kg'', NULL)')$$,
  'LB002', NULL, 'an unknown user ID is refused');
SELECT lab_test.rec('T07-LOT', 'op.moreno', 'WEIGH', 'magnesium glycinate', NULL, 41.250, 'kg', NULL) AS e \gset
SELECT throws_ok(format('SELECT lab_test.app(%L)',
         format('SELECT batch.sign_entry(''op.patel'', NULL, %s, batch.entry_digest(%s))', :e, :e)),
  'LB002', NULL, 'a signature with the user ID alone (no password) is refused');
SELECT throws_ok(format('SELECT lab_test.app(%L)',
         format('SELECT batch.sign_entry(NULL, ''synthetic-op2'', %s, batch.entry_digest(%s))', :e, :e)),
  'LB002', NULL, 'a signature with the password alone (no user ID) is refused');
SELECT ok((SELECT bool_and(secret_hash LIKE '$2a$%' AND position(lab_test.pw(user_id) IN secret_hash) = 0)
             FROM batch.credential),
  'passwords are stored only as bcrypt hashes (pgcrypto), never in clear');
SELECT throws_ok($$SELECT lab_test.app('SELECT secret_hash FROM batch.credential')$$,
  '42501', NULL, 'lab_app cannot read the credential table');
SELECT lab_test.as_owner('UPDATE batch.credential SET active = false WHERE user_id = ''op.patel''');
SELECT throws_ok(format('SELECT lab_test.verify_entry(%s, ''op.patel'')', :e),
  'LB002', NULL, 'a deactivated user ID can no longer sign');
SELECT * FROM finish();
ROLLBACK;
