-- URS-09  A weighing is verified by a second person before the quality review
--         (after 21 CFR 111.260(j)(2)(i) and (ii): who weighed, who verified).
\i tests/lib/begin.sql
SELECT plan(5);
\o /dev/null
SELECT lab_test.open_lot('T09-LOT');
\o
SELECT lab_test.rec('T09-LOT', 'op.moreno', 'WEIGH', 'magnesium glycinate', NULL, 41.250, 'kg', NULL) AS w \gset

SELECT throws_ok(format('SELECT lab_test.verify_entry(%s, ''op.moreno'')', :w),
  'LB003', NULL, 'the person who weighed cannot verify the weighing');
SELECT throws_ok($$SELECT lab_test.sign_lot('T09-LOT', 'qa.okafor', 'reviewed')$$,
  'LB003', NULL, 'the review is refused while a weighing lacks its verification');
SELECT lives_ok(format('SELECT lab_test.verify_entry(%s, ''op.patel'')', :w),
  'a second person verifies the weighing');
SELECT is((SELECT signer_person_id FROM batch.signature WHERE target_entry_id = :w), 'P-OP2',
  'the verification records the verifier, distinct from the weigher');
SELECT lives_ok($$SELECT lab_test.sign_lot('T09-LOT', 'qa.okafor', 'reviewed')$$,
  'the review proceeds once every weighing is verified');
SELECT * FROM finish();
ROLLBACK;
