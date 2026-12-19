export function checkPrivateKeyShape(pem) {
    if (pem.includes("PUBLIC KEY-----")) {
        return "This is a public key. Decryption needs your private key.";
    }
    if (pem.includes("-----BEGIN RSA PRIVATE KEY-----")) {
        return "This key is in PKCS#1 format. Clavimit expects PKCS#8 (-----BEGIN PRIVATE KEY-----).";
    }
    if (pem.includes("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
        return "Password-protected private keys are not supported.";
    }
    if (!pem.startsWith("-----BEGIN PRIVATE KEY-----")) {
        return "Expected a PEM private key starting with -----BEGIN PRIVATE KEY-----.";
    }
    if (!pem.endsWith("-----END PRIVATE KEY-----")) {
        return "The private key looks incomplete.";
    }
    return null;
}

export function updateSigningPublicKeyVisibility(signingPublicKeyDiv, format) {
    signingPublicKeyDiv.hidden = !format.signatureScheme;
}
