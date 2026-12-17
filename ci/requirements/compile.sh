#!/bin/sh
# ?좉툑 ?뚯씪 ?ㅼ떆 留뚮뱾湲?- python:3.12-slim 而⑦뀒?대꼫 ?덉뿉???덊룷 猷⑦듃瑜??묒뾽 ?대뜑濡??ㅽ뻾?쒕떎 (README.md)
set -e
pip install -q pip-tools==7.5.2
cd ci/requirements
for n in hw socketcan cyclonedx zizmor piptools; do
  pip-compile -q --generate-hashes --allow-unsafe --strip-extras --no-emit-index-url --pip-args "--only-binary=:all:" -o "$n.lock" "$n.in"
done
cd ../../testbed
pip-compile -q --generate-hashes --allow-unsafe --strip-extras --no-emit-index-url --pip-args "--only-binary=:all:" -o requirements.lock requirements.in
