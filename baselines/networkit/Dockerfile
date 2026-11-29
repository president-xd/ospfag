# Baseline BL4: NetworKit's dynamic shortest paths (DynDijkstra / DynAPSP), driven by crates/bl-networkit.
#
#   docker build -t ospfag-networkit:1 baselines/networkit
#
# The base image is pinned by digest and every Python package by version (the full `pip freeze`
# of the image is pinned, so dependency versions cannot drift). Versions are recorded in
# /opt/bl-networkit/VERSIONS inside the image.

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

RUN pip install --no-cache-dir --root-user-action=ignore --disable-pip-version-check \
      networkit==11.3 numpy==2.5.5 scipy==1.18.1 tabulate==0.10.0 \
 && python -c "import networkit" \
 && mkdir -p /opt/bl-networkit \
 && { echo "base_image=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"; \
      echo "python=$(python -c 'import sys; print(sys.version.split()[0])')"; \
      echo "networkit=$(python -c 'import networkit; print(networkit.__version__)')"; \
      pip freeze --disable-pip-version-check | sed 's/^/pip=/'; \
    } > /opt/bl-networkit/VERSIONS

COPY nk_adapter.py dyndijkstra_bug.py /opt/bl-networkit/

LABEL org.opencontainers.image.title="ospfag-networkit" \
      org.opencontainers.image.description="NetworKit 11.3 on Python 3.12, baseline BL4 for ospfag" \
      ospfag.networkit.version="11.3"

WORKDIR /work
CMD ["cat", "/opt/bl-networkit/VERSIONS"]
