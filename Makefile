.PHONY: test drill matrix all clean
test:            ## canon_v1 vectors, evidence generators, pgTAP suite, then the naive scenarios (must fail)
	python3 canon/check_vectors.py
	python3 -m unittest discover -s tests/tools
	bash scripts/run_tests.sh
drill:           ## logical export restore into a blank instance, with negative controls
	bash scripts/restore_drill.sh
matrix:          ## traceability matrix from requirements.yaml and the last results in out/
	python3 scripts/build_matrix.py
all: test drill matrix
clean:
	rm -rf out
