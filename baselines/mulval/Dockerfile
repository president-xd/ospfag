# Baseline BL2: the MulVAL attack-graph generator (Ou, Govindavajhala, Appel 2005; Ou, Boyer, McQueen 2006)
# on XSB Prolog, built from pinned sources. Used by crates/bl-mulval.
#
#   docker build -t ospfag-mulval:1 baselines/mulval
#
# Versions are pinned below and recorded in /opt/ospfag/VERSIONS inside the image.

# ---------------------------------------------------------------- build stage
FROM ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb AS build

# XSB 3.8.0 ("Three-Buck Chuck"), the official source release on SourceForge
ARG XSB_URL="https://sourceforge.net/projects/xsb/files/xsb/3.8%20%28Three-Buck%20Chuck%29/XSB38.tar.gz/download"
ARG XSB_SHA256=7cbcc8a178bf386cf0a5c950d9e3977edcbc787fd02f5296f00084c45bbfc1fc
# MulVAL: risksense/mulval, master at the time of writing (last commit 2015-12-18)
ARG MULVAL_REPO=https://github.com/risksense/mulval.git
ARG MULVAL_COMMIT=07d279ff03ab86fc14442e56a7e5c045f47a7bbc

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl git make build-essential gcc-9 g++-9 flex bison default-jdk-headless \
 && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /tmp/xsb.tar.gz "$XSB_URL" \
 && echo "$XSB_SHA256  /tmp/xsb.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/xsb.tar.gz -C /opt \
 && rm /tmp/xsb.tar.gz \
 && cd /opt/XSB/build \
 && ./configure > /tmp/xsb-configure.log 2>&1 \
 && ./makexsb > /tmp/xsb-make.log 2>&1 \
 && echo 'halt.' | /opt/XSB/bin/xsb

RUN git clone "$MULVAL_REPO" /opt/mulval \
 && cd /opt/mulval \
 && git checkout "$MULVAL_COMMIT" \
 && git rev-parse HEAD > /opt/mulval/COMMIT

# Build-recipe fixes only; no MulVAL source file is changed.
#  * The 2015 C++/C code needs a pre-GCC-10 compiler (GCC 11 rejects 'pointer > 0' and defaults to
#    -fno-common, which breaks the shared 'mylval' symbol), so gcc-9/g++-9 from Ubuntu are used.
#  * Bison 3.8 makes graphit.tab.c include graphit.tab.h, so the header is copied, not moved.
RUN cd /opt/mulval \
 && sed -i -e 's/^\tg++ /\tg++-9 /' -e 's/^\tgcc /\tgcc-9 /' \
           -e 's/mv graphit.tab.h y.tab.cpp.h/cp graphit.tab.h y.tab.cpp.h/' src/attack_graph/Makefile \
 && git diff --stat \
 && mkdir -p bin/adapter bin/metrics \
 && MULVALROOT=/opt/mulval PATH="$PATH:/opt/XSB/bin" make \
 && test -x bin/attack_graph && test -f bin/adapter/XMLConstructor.class \
 && rm -rf .git src/attack_graph/*.o

RUN mkdir -p /opt/ospfag \
 && { echo "base_image=ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb"; \
      echo "xsb_url=$XSB_URL"; echo "xsb_sha256=$XSB_SHA256"; \
      echo "xsb_version=$(echo 'halt.' | /opt/XSB/bin/xsb 2>&1 | grep -o 'XSB Version [^ ]*' | head -1)"; \
      echo "mulval_repo=$MULVAL_REPO"; echo "mulval_commit=$(cat /opt/mulval/COMMIT)"; \
      dpkg-query -W -f='build_pkg=${Package} ${Version}\n' gcc-9 g++-9 bison flex make default-jdk-headless; \
    } > /opt/ospfag/VERSIONS

# ---------------------------------------------------------------- runtime stage
FROM ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb

# Java runs MulVAL's XMLConstructor (AttackGraph.xml), the last step of graph_gen.sh.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends default-jre-headless \
 && rm -rf /var/lib/apt/lists/*

COPY --from=build /opt/XSB /opt/XSB
COPY --from=build /opt/mulval /opt/mulval
COPY --from=build /opt/ospfag/VERSIONS /opt/ospfag/VERSIONS
COPY run_mulval.sh timed.sh /opt/ospfag/

RUN sed -i 's/\r$//' /opt/ospfag/*.sh \
 && chmod +x /opt/ospfag/*.sh \
 && mkdir -p /opt/ospfag/wrap \
 && ln -s /opt/ospfag/timed.sh /opt/ospfag/wrap/xsb \
 && ln -s /opt/ospfag/timed.sh /opt/ospfag/wrap/java \
 && dpkg-query -W -f='runtime_pkg=${Package} ${Version}\n' default-jre-headless >> /opt/ospfag/VERSIONS

ENV MULVALROOT=/opt/mulval \
    PATH=/opt/ospfag/wrap:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/XSB/bin:/opt/mulval/bin:/opt/mulval/utils

# Self-test on MulVAL's own 3-host example from the papers (workStation is compromised through
# NFS). This also compiles MulVAL's Prolog libraries to .xwam once, at build time.
RUN mkdir /tmp/selftest && cd /tmp/selftest \
 && cp /opt/mulval/testcases/3host/input.P . \
 && graph_gen.sh input.P -l \
 && grep -q '"execCode(workStation,root)"' VERTICES.CSV \
 && cd / && rm -rf /tmp/selftest /tmp/runs

LABEL org.opencontainers.image.title="ospfag-mulval" \
      org.opencontainers.image.description="MulVAL (risksense/mulval 07d279f) on XSB 3.8.0, baseline BL2 for ospfag" \
      ospfag.xsb.version="3.8.0" \
      ospfag.mulval.commit="07d279ff03ab86fc14442e56a7e5c045f47a7bbc"

WORKDIR /tmp
CMD ["cat", "/opt/ospfag/VERSIONS"]
