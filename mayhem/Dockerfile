# syntax=docker/dockerfile:1.7
#
# Commit image for nasa/cFE. cFE does not build alone: it needs NASA's OSAL and PSP and a mission
# config directory. Those come from the nasa/cFS bundle at the commits its `cfe` submodule pins
# (the bundle's cfe submodule = upstream a80ef819), cached read-only under /opt/toolchains/deps.
# mayhem/build.sh assembles a mission tree from them plus this checkout and builds it offline.
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG COVERAGE_FLAGS=
ARG MAYHEM_JOBS=

USER root
RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
    apt-get update && apt-get install -yq --no-install-recommends cmake git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# OSAL, PSP and the cFS bundle (only its sample_defs mission config is used), pinned by commit.
ARG OSAL_COMMIT=0649c747e5aa739ca99467a89d7957ff7042b02a
ARG PSP_COMMIT=a10f8e5b4836257e08e56c309881d9886ebbf746
ARG CFS_COMMIT=015aaa342a14c4737b507d67cc16f94dc2cf5f68
ARG ELF2CFETBL_COMMIT=bb01919e5c7974650d381690c5b0d2038470e597
RUN set -e; fetch() { d="/opt/toolchains/deps/$1/src"; mkdir -p "$d"; cd "$d"; git init -q; \
      git remote add origin "$2"; git fetch -q --depth 1 origin "$3"; git checkout -q FETCH_HEAD; \
      [ "$(git rev-parse HEAD)" = "$3" ]; rm -rf .git; }; \
    fetch osal-0649c74 https://github.com/nasa/osal "$OSAL_COMMIT"; \
    fetch psp-a10f8e5 https://github.com/nasa/PSP "$PSP_COMMIT"; \
    fetch cfs-015aaa3 https://github.com/nasa/cFS "$CFS_COMMIT"; \
    fetch elf2cfetbl-bb01919 https://github.com/nasa/elf2cfetbl "$ELF2CFETBL_COMMIT"; \
    chmod -R a+rX,go-w /opt/toolchains/deps

USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
