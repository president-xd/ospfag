# Tool downloads (lab and baselines)

`data/MANIFEST.md` lists the data files (maps and vulnerability feeds). This file lists the tools the lab and the baselines downloaded, all on 2026-11-29, with the pins that make them reproducible. Images are pinned by digest in the Dockerfiles or commands that use them; Rust crates are pinned in `Cargo.lock`.

## Docker images

| Image | Used by | Digest | Size on disk |
|---|---|---|---|
| `quay.io/frrouting/frr:10.4.1` | Lab (`crates/lab`): real OSPF routers | `sha256:97a281a1473cae1f762ceab87cbcc53a2e102053877421e8b4606422aae45442` | 289 MB |
| `nicolaka/netshoot:v0.14` | Lab: hosts and probes | `sha256:7f08c4aff13ff61a35d30e30c5c1ea8396eac6ab4ce19fd02d5a4b3b5d0d09a2` | 853 MB |
| `httpd:2.4.49` (Docker official image of Apache httpd) | Lab (`ospfag-lab exploit`): a real server with CVE-2021-41773, exploited through the lab's routers | `sha256:dcba0d12e2362fb0c50ec524ae8aa1cca4a4ba7216617a57e7bbca20767e79cc` | 55 MB |
| `batfish/allinone` (tag `2026.08.27.3685`, `latest` on 2026-11-29) | BL5 Batfish (`crates/bl-batfish`) | `sha256:54cb0ed94fd9a3c1ca0985f73e5be479e955cee9b9f6a6799b66be3364fd8e5c` | 2.24 GB |
| `ubuntu:22.04` | Base of the BL2 MulVAL image | `sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb` | 120 MB |
| `python:3.12-slim` | Base of the BL4 NetworKit image | `sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | 179 MB |
| `debian:bookworm-slim` | Base of the lab's BIRD router image | `sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | 116 MB |

Two images are built locally from these bases (their image IDs depend on the build, so the Dockerfiles are the record):

- `ospfag-mulval:1` from `baselines/mulval/Dockerfile`;
- `ospfag-networkit:1` from `baselines/networkit/Dockerfile`;
- `ospfag-bird:1` from `lab/images/bird/Dockerfile` (139 MB on disk).

## Sources and packages inside the built images

| What | Version | Source | Pin |
|---|---|---|---|
| XSB Prolog (for MulVAL) | 3.8.0 | `https://sourceforge.net/projects/xsb/files/xsb/3.8%20%28Three-Buck%20Chuck%29/XSB38.tar.gz/download` | SHA-256 `7cbcc8a178bf386cf0a5c950d9e3977edcbc787fd02f5296f00084c45bbfc1fc` (checked during the build) |
| MulVAL | master of 2015-12-18 | `https://github.com/risksense/mulval.git` | commit `07d279ff03ab86fc14442e56a7e5c045f47a7bbc` |
| Ubuntu packages for the MulVAL build (gcc-9, bison, flex, OpenJDK 11) | as listed in `baselines/mulval/README.md` | Ubuntu 22.04 archive | versions recorded in the image (`VERSIONS`) |
| NetworKit | 11.3 | PyPI | `networkit==11.3`, with `numpy==2.5.5`, `scipy==1.18.1`, `tabulate==0.10.0`; the full `pip freeze` is in the image (`/opt/bl-networkit/VERSIONS`) |
| pybatfish | 2026.8.27.3685 | inside the Batfish image | (part of the image digest above) |
| BIRD (lab routers) | 2.0.12-7 | Debian bookworm package `bird2`, with `iproute2` and `procps` | versions recorded in the image (`/VERSIONS`) |

The NetworKit 11.3 source tarball (`https://github.com/networkit/networkit/archive/refs/tags/11.3.tar.gz`, SHA-256 `5aa5813110438270e9bb83c73f597943c4c5bedd5a9634fdaf5f2052a0053ba4`) was downloaded only to read the code of `DynDijkstra` and `DynAPSP`; it is not used by any build.

## Rust crates

Everything is in the root `Cargo.lock`. Notable pins: `differential-dataflow = 0.26.1` and `timely = 0.32.0` (BL7, pinned with `=` in `crates/bl-ddflow/Cargo.toml`). The exact-optimum experiment uses `good_lp = 1.15.3` with the pure-Rust `microlp = 0.6.0` solver (no C or C++ solver library).
