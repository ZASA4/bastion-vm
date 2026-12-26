# Stage 1: Native C++20 core, CLI & reverse proxy builder
FROM debian:bookworm-slim AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    g++ gcc make ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN make -j"$(nproc)" release

# Stage 2: Hardened non-root runtime image (ships both bastion-vm and bastion-proxy)
FROM python:3.12-slim AS runtime
RUN groupadd -r bastion && useradd -r -g bastion -d /app -s /usr/sbin/nologin bastion
WORKDIR /app
COPY --from=builder /src/build/libbastion_vm.so /app/build/libbastion_vm.so
COPY --from=builder /src/build/bastion-vm /usr/local/bin/bastion-vm
COPY --from=builder /src/build/bastion-proxy /usr/local/bin/bastion-proxy
COPY runtime /app/runtime
ENV PYTHONPATH=/app/runtime \
    BASTION_VM_LIB=/app/build/libbastion_vm.so \
    LD_LIBRARY_PATH=/app/build \
    PYTHONUNBUFFERED=1
USER bastion
LABEL org.opencontainers.image.title="bastion-vm" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.description="Sovereign Zero-Dependency AI Execution Appliance"
EXPOSE 8080 8787
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)"
ENTRYPOINT ["python3", "-m", "bastion_vm.cli", "--serve", "--host", "0.0.0.0", "--port", "8080"]
