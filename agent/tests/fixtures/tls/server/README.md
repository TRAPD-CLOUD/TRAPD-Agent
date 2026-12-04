Loopback TLS server fixture for `agent/src/http` tests (test material only, never
trusted by a real agent). P-256 CA and a `localhost` leaf, valid for 100 years.
The CA key was discarded after signing. Regenerate with:

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem \
        -days 36500 -subj "/CN=TRAPD Test Loopback CA" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign"
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=localhost"
    printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > ext
    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -out leaf.pem -days 36500 -extfile ext
    openssl pkcs8 -topk8 -nocrypt -in leaf.key -out leaf.key   # PKCS#8
