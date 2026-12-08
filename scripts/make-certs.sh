#!/bin/sh
# Creates a throwaway lab CA and the certificates the lab needs.
# Also creates a second, unrelated CA used to show backend verification failing.
set -eu
cd /certs
if [ -f .done ]; then echo "certs already present"; exit 0; fi
apk add --no-cache openssl >/dev/null

ca() { # name
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$1" \
    -keyout "$1.key" -out "$1.crt" 2>/dev/null
}
leaf() { # name ca san
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout "$1.key" -out "$1.csr" 2>/dev/null
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$3" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA "$2.crt" -CAkey "$2.key" -CAcreateserial \
    -days 30 -extfile "$1.ext" -out "$1.crt" 2>/dev/null
  rm -f "$1.csr" "$1.ext"
}

ca lab-ca            # trusted by clients and by the edge for the backend leg
ca wrong-ca          # an unrelated CA; the edge is told to trust it for one test host
leaf edge  lab-ca "DNS:www.example.test,DNS:badverify.example.test"
leaf sites lab-ca "DNS:allowed.example.test,DNS:blocked.example.test"
leaf lb    lab-ca "DNS:lb.internal.example.test"
cat lb.crt lb.key > lb.pem   # HAProxy wants certificate and key in one file

chmod 644 ./*.crt ./*.key ./*.pem
touch .done
echo "certificates created"
