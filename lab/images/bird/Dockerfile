# Second, independent OSPF implementation for the lab: BIRD 2 (open source, https://bird.network.cz/).
#   docker build -t ospfag-bird:1 lab/images/bird
# The base image is pinned by digest; the BIRD version installed is recorded in /VERSIONS.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update \
 && apt-get install -y --no-install-recommends bird2 iproute2 procps \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/bird /etc/bird \
 && { echo "base_image=debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e"; \
      echo "bird=$(dpkg-query -W -f='${Version}' bird2)"; echo "iproute2=$(dpkg-query -W -f='${Version}' iproute2)"; } > /VERSIONS \
 && printf 'router id 1.1.1.1;\nprotocol device { scan time 1; }\n' > /etc/bird/bird.conf
LABEL org.opencontainers.image.title="ospfag-bird" ospfag.bird.package="bird2 (Debian bookworm)"
CMD ["bird", "-f", "-c", "/etc/bird/bird.conf", "-s", "/run/bird/bird.ctl"]
