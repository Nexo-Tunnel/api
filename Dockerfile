FROM rust:1-slim-bookworm AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked -p nexo-api

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /var/lib/nexo --shell /usr/sbin/nologin nexo \
    && install -d -m 750 -o nexo -g nexo /var/lib/nexo /opt/nexo/web \
    && install -d -m 750 -o root -g nexo /etc/nexo
COPY --from=build /src/target/release/nexo-api /usr/local/bin/nexo-api
ENV NEXO_BIND=0.0.0.0:8080 \
    NEXO_DATA_DIR=/var/lib/nexo \
    NEXO_WEB_DIR=/opt/nexo/web
USER nexo
VOLUME ["/var/lib/nexo"]
EXPOSE 8080
ENTRYPOINT ["nexo-api"]
CMD ["serve"]
