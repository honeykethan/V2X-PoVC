# V2X-SHIELD X.509 demo PKI

`v2x-shield-trust-bundle.pem` is one PEM bundle containing the self-signed root CA certificate followed by leaf certificates for `RSU-01`, `UNO-Q-01`, and `UNO-Q-02`. Each leaf certificate contains the corresponding Ed25519 public key from `Infra-Trafic Ligh Rpi/keys/trusted_senders.json`, a device URI SAN, and a digital-signature key usage.

The individual certificates are provided as `v2x-shield-root-ca.crt`, `RSU-01.crt`, `UNO-Q-01.crt`, and `UNO-Q-02.crt`. The root CA private key is stored separately at `private/v2x-shield-root-ca.key` with filesystem mode 0600. Keep it private; it signs certificates and is not a V2X message-signing key.

## Important integration notes

- These files are generated X.509 credentials; the current V2X verifier still reads raw public keys from `trusted_senders.json`. The certificates are not yet embedded in or checked against live V2X messages.
- The repository's `Infra-Trafic Ligh Rpi/keys/signing.key` currently derives the public key registered as `UNO-Q-01`, not the key registered as `RSU-01`. The `RSU-01.crt` therefore certifies the registered RSU public key, but the current RSU signer file will not validate with it. Correct and deploy the RSU key pairing before relying on the RSU certificate.
- Vehicle A and Vehicle B signing keys match the public keys used for their certificates.

The root certificate is a project demo trust anchor, not a public or production CA certificate. The generated leaf certificates are valid for three years from creation.
