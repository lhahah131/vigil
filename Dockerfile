FROM rust:1.85-slim-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    yara \
    sleuthkit \
    tesseract-ocr \
    poppler-utils \
    python3 \
    python3-pip \
    ca-certificates \
  && pip3 install --no-cache-dir --break-system-packages volatility3 \
  && rm -rf /var/lib/apt/lists/*
# Optional external reverse-engineering tool (`rea`) stays separate from this image;
# vigil emits `[HANDOFF -> rea]` metadata when ELF/PE or unknown encrypted binaries are found.

COPY --from=builder /app/target/release/vigil /usr/local/bin/vigil
COPY rules /app/rules
WORKDIR /app

ENTRYPOINT ["vigil"]
CMD ["mcp-server"]
