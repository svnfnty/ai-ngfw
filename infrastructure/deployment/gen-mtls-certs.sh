#!/usr/bin/env bash
# Generate lab CA, control-plane server certificate, and gateway mTLS client certificate.
set -euo pipefail

OUT_DIR="${1:-infrastructure/deployment/certs}"
mkdir -p "$OUT_DIR"

openssl genrsa -out "$OUT_DIR/ca.key" 4096
openssl req -x509 -new -nodes -key "$OUT_DIR/ca.key" -sha256 -days 365 \
  -subj "/CN=AI-NGFW-Lab-CA" -out "$OUT_DIR/ca.crt"

# Control plane server cert
openssl genrsa -out "$OUT_DIR/server.key" 2048
openssl req -new -key "$OUT_DIR/server.key" -subj "/CN=control-plane.ai-ngfw.lab" -out "$OUT_DIR/server.csr"
openssl x509 -req -in "$OUT_DIR/server.csr" -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -out "$OUT_DIR/server.crt" -days 365 -sha256

# Gateway mTLS client cert
openssl genrsa -out "$OUT_DIR/gateway.key" 2048
openssl req -new -key "$OUT_DIR/gateway.key" -subj "/CN=gw-cloud-01" -out "$OUT_DIR/gateway.csr"
openssl x509 -req -in "$OUT_DIR/gateway.csr" -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -out "$OUT_DIR/gateway.crt" -days 365 -sha256

echo "Generated mTLS certificates in $OUT_DIR"

