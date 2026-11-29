# A self-contained test CA plus a leaf certificate for `sans`, for VM tests that
# impersonate a TLS service. Each call mints an independent CA; nodes trust it
# with `security.pki.certificateFiles = [ result.caFile ]`.
#
#   (import ./cert.nix { inherit pkgs; }) { name = "relay"; sans = [ "*.relay.n0.iroh.link" ]; }
#   # -> { caFile, certFile, keyFile }
{ pkgs }:

{ name, sans }:

let
  inherit (pkgs) lib;
  certs = pkgs.runCommand "${name}-test-certs" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir -p $out
    cat > ca.cnf <<'CNF'
    [ req ]
    distinguished_name = dn
    x509_extensions = v3_ca
    prompt = no
    [ dn ]
    CN = ${name} test CA
    [ v3_ca ]
    basicConstraints = critical, CA:true
    keyUsage = critical, keyCertSign, cRLSign
    CNF
    openssl req -x509 -newkey rsa:2048 -nodes -days 36500 -sha256 -config ca.cnf \
      -keyout $out/ca-key.pem -out $out/ca.pem

    cat > leaf.cnf <<'CNF'
    [ req ]
    distinguished_name = dn
    req_extensions = v3_req
    prompt = no
    [ dn ]
    CN = ${builtins.head sans}
    [ v3_req ]
    basicConstraints = CA:false
    keyUsage = critical, digitalSignature, keyEncipherment
    extendedKeyUsage = serverAuth
    subjectAltName = @alt
    [ alt ]
    ${lib.concatStringsSep "\n" (lib.imap1 (i: san: "DNS.${toString i} = ${san}") sans)}
    CNF
    openssl req -newkey rsa:2048 -nodes -sha256 -config leaf.cnf \
      -keyout $out/leaf-key.pem -out leaf.csr
    openssl x509 -req -in leaf.csr -CA $out/ca.pem -CAkey $out/ca-key.pem -CAcreateserial \
      -days 36500 -sha256 -extensions v3_req -extfile leaf.cnf -out $out/leaf.pem
  '';
in
{
  caFile = "${certs}/ca.pem";
  certFile = "${certs}/leaf.pem";
  keyFile = "${certs}/leaf-key.pem";
}
