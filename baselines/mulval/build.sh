#!/bin/sh
# Build the MulVAL baseline image and print its versions and size.
#   sh baselines/mulval/build.sh
set -e
here=$(cd "$(dirname "$0")" && pwd)
docker build -t ospfag-mulval:1 "$here"
docker run --rm --name ospfag-mulval-versions ospfag-mulval:1
docker image inspect ospfag-mulval:1 --format 'image size: {{.Size}} bytes'
