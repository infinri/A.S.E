FROM rust:1.100.1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock build.rs ./
COPY src/ src/
COPY dashboard/ dashboard/
COPY data/ data/
COPY migrations/ migrations/
COPY providers/ providers/
RUN cargo build --locked --release --bin ase

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libz1 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/ase /usr/local/bin/ase
COPY --from=build /src/dashboard/fonts/*-OFL.txt /usr/share/doc/ase/fonts/
ENV ASE_CONFIG=/state/ase.toml HOME=/state
WORKDIR /state
USER 65532:65532
ENTRYPOINT ["ase"]
