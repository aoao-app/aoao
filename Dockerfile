FROM rust:1.100-bookworm AS build
WORKDIR /src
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
