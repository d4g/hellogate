# Test data

`server-cert.pem` / `server-key.pem` and `other-cert.pem` / `other-key.pem` are throwaway
self-signed certificates for the local HTTPS test server of `test_bridge.py`. They are
shaped like a typical self-signed service certificate: `CA:FALSE`, SAN `localhost` and
`127.0.0.1`, valid for 100 years. The keys protect nothing; never trust these
certificates anywhere else.

Generated with OpenSSL 3.2 (once per name):

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 36500 \
      -subj "/CN=localhost" -addext "basicConstraints=critical,CA:FALSE" \
      -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
      -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=serverAuth" \
      -keyout server-key.pem -out server-cert.pem
