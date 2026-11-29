.PHONY: test drill matrix catalog all clean
test:            ## canon_v1 vectors, evidence generators, pgTAP suite, then the naive scenarios (must fail)
	python3 canon/check_vectors.py
	python3 -m unittest discover -s tests/tools
	bash scripts/run_tests.sh
drill:           ## logical export restore into a blank instance, with negative controls
	bash scripts/restore_drill.sh
matrix:          ## traceability matrix from requirements.yaml and the last results in out/
	python3 scripts/build_matrix.py
catalog:         ## regenerate db/catalog_reference.txt from a clean install of db/migrations (after a migration changes)
	bash -c 'source scripts/lib.sh && fresh_db lab_catalog && { echo "# Catalog of a clean install of db/migrations (make catalog). scripts/verify_external.py compares a restored copy with it;"; echo "# scripts/run_tests.sh fails while a fresh install differs. Built-in objects (oid below 16384) are not listed."; python3 scripts/verify_external.py --catalog-of lab_catalog; } > db/catalog_reference.txt'
all: test drill matrix
clean:
	rm -rf out
