-- Synthetic dataset for the restore drill: one released lot with a correction and signatures,
-- one lot still open. Every name, value and identifier is invented. Run by restore_drill.sh
-- through a real connection of the application login (lab_app), in the writer's time zone.
\set ON_ERROR_STOP 1
\o /dev/null
SET TimeZone = 'America/Chicago';
SELECT session_user = 'lab_app' AS is_app \gset
\if :is_app
\else
  \echo 'seed_synthetic.sql must be run by the application login lab_app'
  \quit 3
\endif

SELECT batch.open_lot('op.moreno', 'synthetic-op1', 'SYN-LOT-0001',
                      'Magnesium glycinate 200 mg capsules (synthetic)', 'MMR-SYN-07 rev 3');
SELECT batch.record_entry('op.moreno', 'synthetic-op1', 'SYN-LOT-0001', 'WEIGH', 'magnesium glycinate',
                          NULL, 41.250, 'kg', NULL) AS w1 \gset
SELECT batch.record_entry('op.moreno', 'synthetic-op1', 'SYN-LOT-0001', 'WEIGH', 'microcrystalline cellulose',
                          NULL, 8.40, 'kg', NULL) AS w2 \gset
SELECT batch.correct_entry('op.moreno', 'synthetic-op1', :w2, NULL, 8.04, 'kg', NULL,
                           'Transcription error: balance printout BAL-SYN-02 reads 8.04 kg') AS w2c \gset
SELECT batch.record_entry('op.patel', 'synthetic-op2', 'SYN-LOT-0001', 'BLEND', 'blend time',
                          NULL, NULL, NULL, interval '20 minutes');
SELECT batch.record_entry('op.patel', 'synthetic-op2', 'SYN-LOT-0001', 'ENCAP', 'mean fill weight',
                          NULL, 0.502, 'g', NULL);
SELECT batch.record_entry('op.patel', 'synthetic-op2', 'SYN-LOT-0001', 'IPC', 'moisture',
                          NULL, 3.1, '%', NULL);
SELECT batch.sign_entry('op.patel', 'synthetic-op2', :w1, batch.entry_digest(:w1));
SELECT batch.sign_entry('op.patel', 'synthetic-op2', :w2c, batch.entry_digest(:w2c));
SELECT batch.sign_lot('qa.okafor', 'synthetic-qa1', 'SYN-LOT-0001', 'reviewed', batch.lot_digest('SYN-LOT-0001'));
SELECT batch.sign_lot('qa.okafor', 'synthetic-qa1', 'SYN-LOT-0001', 'approved for release',
                      batch.lot_digest('SYN-LOT-0001'));

SELECT batch.open_lot('op.patel', 'synthetic-op2', 'SYN-LOT-0002',
                      'Magnesium glycinate 200 mg capsules (synthetic)', 'MMR-SYN-07 rev 3');
SELECT batch.record_entry('op.patel', 'synthetic-op2', 'SYN-LOT-0002', 'WEIGH', 'magnesium glycinate',
                          NULL, 40.980, 'kg', NULL) AS v1 \gset
SELECT batch.sign_entry('op.moreno', 'synthetic-op1', :v1, batch.entry_digest(:v1));
SELECT batch.record_entry('op.patel', 'synthetic-op2', 'SYN-LOT-0002', 'WEIGH', 'microcrystalline cellulose',
                          NULL, 8.10, 'kg', NULL);
SELECT batch.record_entry('op.patel', 'synthetic-op2', 'SYN-LOT-0002', 'BLEND', 'blend time',
                          NULL, NULL, NULL, interval '22 minutes 30 seconds');
\o
