-- URS-08  (rule chosen for this lab) No release without a quality review signed by a person who
--         performed none of the lot's entries; the releaser must not be such a person either.
--         Persons are compared, not user IDs. A change after the review requires a new review.
\i tests/lib/begin.sql
SELECT plan(13);

-- Lot A: operators performed the steps, and quality person P-QA1 recorded an in-process check.
\o /dev/null
SELECT lab_test.make_lot('T08-A');
SELECT lab_test.rec('T08-A', 'qa.okafor', 'IPC', 'moisture', NULL, 3.1, 'pct', NULL);
\o

SELECT throws_ok($$SELECT lab_test.sign_lot('T08-A', 'qa.whitfield', 'approved for release')$$,
  'LB003', NULL, 'no release without a quality review');
SELECT throws_ok($$SELECT lab_test.sign_lot('T08-A', 'op.moreno', 'reviewed')$$,
  'LB003', NULL, 'an operator who is not quality personnel cannot review');
SELECT throws_ok($$SELECT lab_test.sign_lot('T08-A', 'qa.okafor', 'reviewed')$$,
  'LB003', NULL, 'a quality person who performed an entry of the lot cannot review it');
SELECT lives_ok($$SELECT lab_test.sign_lot('T08-A', 'qa.whitfield', 'reviewed')$$,
  'a quality person who performed no entry reviews the lot');
SELECT throws_ok($$SELECT lab_test.sign_lot('T08-A', 'qa.okafor', 'approved for release')$$,
  'LB003', NULL, 'a person who performed an entry cannot release the lot');
SELECT lives_ok($$SELECT lab_test.sign_lot('T08-A', 'qa.whitfield', 'approved for release')$$,
  'release signed by a person different from every operator');
SELECT is(batch.lot_status('T08-A'), 'released', 'the lot is released');
SELECT throws_ok($$SELECT lab_test.sign_lot('T08-A', 'qa.whitfield', 'rejected')$$,
  'LB003', NULL, 'a lot has one release decision');

-- Lot B: P-QA2 recorded an entry under a second user ID, then tries to review with the first.
\o /dev/null
SELECT lab_test.make_lot('T08-B');
SELECT lab_test.rec('T08-B', 'qa.whitfield.2', 'IPC', 'moisture', NULL, 3.3, 'pct', NULL);
\o
SELECT throws_ok($$SELECT lab_test.sign_lot('T08-B', 'qa.whitfield', 'reviewed')$$,
  'LB003', NULL, 'persons are compared, not accounts: another user ID of the same person is refused');
\o /dev/null
SELECT lab_test.sign_lot('T08-B', 'qa.okafor', 'reviewed');
\o
SELECT is(batch.lot_status('T08-B'), 'reviewed', 'reviewed while the review covers the record');
\o /dev/null
SELECT lab_test.correct(lab_test.entry_of('T08-B', 'microcrystalline cellulose'), 'op.moreno', 8.04, 'kg', 'Transcription error');
\o
SELECT is(batch.lot_status('T08-B'), 'review required',
  'after a correction the status says review required, by the same condition that blocks release');
SELECT throws_ok($$SELECT lab_test.sign_lot('T08-B', 'qa.okafor', 'approved for release')$$,
  'LB003', NULL, 'a correction after the review blocks release until the record is reviewed again');
SELECT throws_ok($$SELECT lab_test.sign_lot('T08-B', 'qa.okafor', 'reviewed')$$,
  'LB003', NULL, 'the re-review waits for the corrected weighing to be verified by a second person');
SELECT * FROM finish();
ROLLBACK;
