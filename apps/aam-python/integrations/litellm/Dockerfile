# syntax=docker/dockerfile:1.7
# AAM inside the LiteLLM proxy image — for a deployment that runs the stock LiteLLM image (a container
# platform, Kubernetes, a VM). Build from the repository root (the build needs apps/gate for gate-core):
#
#   docker build -f apps/aam-python/integrations/litellm/Dockerfile -t litellm-aam .
#
# Input — the proxy config is NOT baked into the image (it carries model keys): mount your
# litellm_config.yaml, with the guardrails block from litellm_config.snippet.yaml merged in, at
# /app/config.yaml (on a platform: a secret file; locally: -v "$PWD/litellm_config.yaml:/app/config.yaml:ro").
#
#   docker run --rm -p 4000:4000 -v "$PWD/litellm_config.yaml:/app/config.yaml:ro" litellm-aam
#
# The base image is Wolfi (apk, glibc) with LiteLLM in /app/.venv and no pip or compiler, so the wheel is
# built in the official maturin image (manylinux2014, abi3: any CPython >= 3.10) and installed with uv.
# Build for the deployment's CPU with --platform (e.g. linux/amd64); the wheel follows the platform.
# `aam_guardrail.py` goes into site-packages, so `guardrail: aam_guardrail.AamGuardrail` imports wherever
# the config file lives. The default base is litellm 1.103.2, the release AAM was verified against, pinned
# by its multi-arch index digest; pass --build-arg LITELLM_IMAGE=… to deploy another (pin it too).

ARG LITELLM_IMAGE=ghcr.io/berriai/litellm:v1.103.2@sha256:f63fb81b831b170ec16851e23c36ac5bf52ef106b271406429524a2ed730bbfd

FROM ghcr.io/pyo3/maturin:v1.15.0 AS build
COPY apps/gate /src/apps/gate
COPY apps/aam-python /src/apps/aam-python
RUN maturin build --release --strip --out /wheels -m /src/apps/aam-python/Cargo.toml

FROM ${LITELLM_IMAGE}
RUN --mount=from=ghcr.io/astral-sh/uv:0.13.4@sha256:9f130421e930bfbdc563c00740466603f8723158e90297d07957c2294640262b,source=/uv,target=/usr/local/bin/uv \
    --mount=from=build,source=/wheels,target=/wheels \
    uv pip install --python /app/.venv/bin/python --no-index --find-links /wheels archangel-aam
COPY apps/aam-python/integrations/litellm/aam_guardrail.py /tmp/aam_guardrail.py
RUN mv /tmp/aam_guardrail.py "$(/app/.venv/bin/python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')/" \
 && /app/.venv/bin/python -c 'import aam_guardrail, archangel_aam; print("AAM", archangel_aam.__version__, archangel_aam.judge("hello").action.value)'
CMD ["--config", "/app/config.yaml", "--port", "4000"]
