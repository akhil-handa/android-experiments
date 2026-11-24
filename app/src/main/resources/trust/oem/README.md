# OEM attestation roots (Sunmi / PAX / Ingenico)

POS terminals without Google Mobile Services are often **not** provisioned with Google attestation keys.
Their Keystore attestation chains may end in an OEM or SoC-vendor root instead. The verifier rejects those
chains (root type `UNKNOWN`) until you explicitly trust the root.

To trust a vendor root:

1. Ask the vendor (through an official support channel) whether the model supports hardware-backed key
   attestation, and for its attestation root certificate and SHA-256 fingerprint.
2. Cross-check the fingerprint against the root in a real device chain. The sample app prints each
   certificate's subject, issuer and SHA-256 fingerprint.
3. Put the PEM in this folder and add a line to `../anchors.txt`:
   `OEM|<Vendor> Key Attestation Root|trust/oem/<file>.pem`
4. Get a security review before shipping. Trusting a root means trusting every key it ever signed.
