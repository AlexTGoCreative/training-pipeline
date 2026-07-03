# --- Stage 1: build the native agatha/argus feature extractor from source ---
# Kept separate from the Python stage so the FE/parser source (vendored under
# vendor/argus-fe/, mirrored from argus-engine/ext/argus-fe) can change and
# rebuild without needing anything Python-related re-fetched.
FROM rust:slim-bookworm AS fe-builder

RUN apt-get update -qq && apt-get install -y -qq clang && rm -rf /var/lib/apt/lists/*

# Keep build time reasonable; does not affect extractor correctness, only
# runtime codegen optimization level (see agatha-training/dataset-tools/EXTRACTOR.md).
ENV CARGO_PROFILE_RELEASE_LTO=off
ENV CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16

WORKDIR /build/argus-fe
COPY vendor/argus-fe/ .
RUN cargo build --release

# --- Stage 2: the training-pipeline Python package + baked-in extractor ---
FROM python:3.11-slim-bookworm

COPY pyproject.toml /opt/training-pipeline/
COPY src /opt/training-pipeline/src
COPY README.md /opt/training-pipeline/

RUN pip install --no-cache-dir "/opt/training-pipeline[ml]"

COPY extractors/pe_argus_fe/__init__.py /opt/extractors/pe_argus_fe/__init__.py
COPY --from=fe-builder /build/argus-fe/target/release/libargus_fe.so /opt/extractors/pe_argus_fe/libargus_fe.so
ENV PYTHONPATH="/opt/extractors:${PYTHONPATH}"
