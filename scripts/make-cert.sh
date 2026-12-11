#!/bin/sh
# Creates a self-signed certificate for localhost in certs/ (ignored by git).
set -e
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout certs/key.pem -out certs/cert.pem \
  -days 7 -subj /CN=localhost 2>/dev/null
echo "Certificate written to certs/"
