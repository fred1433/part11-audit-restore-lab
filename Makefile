.PHONY: test drill matrix all clean
test:            ## pgTAP suite on a fresh database, then the naive scenarios (must fail)
	bash scripts/run_tests.sh
drill:           ## logical export restore into a blank instance, with negative controls
	bash scripts/restore_drill.sh
matrix:          ## traceability matrix from requirements.yaml and the last results in out/
	python3 scripts/build_matrix.py
all: test drill matrix
clean:
	rm -rf out
