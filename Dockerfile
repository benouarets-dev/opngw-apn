# The relay as a static musl binary in an empty image. Keys are mounted at run time and named by
# their paths (OPNGW_APN_KEY_FILE, OPNGW_APN_SEAL_KEY_FILE); nothing secret is built in.
FROM rust:1.100-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY src src
RUN cargo build --release --locked && strip target/release/opngw-apn

FROM scratch
COPY --from=build /src/target/release/opngw-apn /opngw-apn
ENV OPNGW_APN_LISTEN=0.0.0.0:8080 OPNGW_APN_DATABASE=/data/relay.sqlite3
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/opngw-apn"]
