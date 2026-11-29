# One image for the two database servers and for the tool container that runs the scripts.
# Base pinned by digest (postgres:16, Debian); pgTAP and pg_prove come from the PGDG repository
# that the official image already configures.
FROM postgres:16@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      postgresql-16-pgtap libtap-parser-sourcehandler-pgtap-perl \
      nodejs python3 python3-yaml make git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && git config --system --add safe.directory /lab
