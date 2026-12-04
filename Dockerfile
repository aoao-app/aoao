# 依赖与源码分层：源码改动只重编本仓库 crate，第三方依赖走 cargo-chef 缓存层
FROM lukemathwalker/cargo-chef:0.1.78-rust-1.100.1-bookworm AS chef
WORKDIR /src

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS build
COPY --from=planner /src/recipe.json ./
RUN cargo chef cook --release --recipe-path recipe.json
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p ao-ap -p ao-check

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --home-dir /var/lib/ao ao \
    && mkdir -p /var/lib/ao /etc/ao \
    && chown 10001:10001 /var/lib/ao
COPY --from=build /src/target/release/ao-ap /usr/local/bin/ao-ap
COPY --from=build /src/target/release/ao-check /usr/local/bin/ao-check
COPY files/ap.toml /etc/ao/ap.toml
USER ao
VOLUME ["/var/lib/ao"]
EXPOSE 7000/udp
HEALTHCHECK --interval=30s --timeout=3s CMD ["/usr/local/bin/ao-ap", "--probe", "127.0.0.1:7100"]
ENTRYPOINT ["/usr/local/bin/ao-ap", "--config", "/etc/ao/ap.toml"]
