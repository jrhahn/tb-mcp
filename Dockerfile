FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p tb-mcp

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/tb-mcp /tb-mcp
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/tb-mcp"]
