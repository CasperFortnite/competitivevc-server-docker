# Competitive VC server for Linux (Synology, any x86 or ARM Docker host).
# Build context is the project folder:   docker build -f docker/Dockerfile -t competitive-vc .
FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends g++ libssl-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN g++ -std=c++17 -O2 -I. server_linux.cpp server_core.cpp crypto_openssl.cpp textutil.cpp \
    -o /cvc-server -lssl -lcrypto -pthread

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 && rm -rf /var/lib/apt/lists/*
COPY --from=build /cvc-server /usr/local/bin/cvc-server
ENV CVC_DATA=/data CVC_PORT=40000
VOLUME /data
EXPOSE 40000/tcp 40000/udp
ENTRYPOINT ["cvc-server"]
