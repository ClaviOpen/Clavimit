const VERIFICATION_MESSAGES = {
    signature: {
        verified: {
            text: "✓ Signature verified",
            type: "success",
        },
        invalid: {
            text: "✗ Invalid signature",
            type: "error",
        },
        unverified: {
            text: "⚠ Signature not verified",
            type: "warning",
        },
    },
    senderFingerprint: {
        matched: {
            text: "✓ Sender signing fingerprint matches",
            type: "success",
        },
        mismatched: {
            text: "✗ Sender signing fingerprint mismatch",
            type: "error",
        },
        unchecked: {
            text: "⚠ Sender fingerprint not checked",
            type: "warning",
        },
    },
    recipientFingerprint: {
        matched: {
            text: "✓ You are the intended recipient",
            type: "success",
        },
        sender_copy: {
            text: "✓ Authorized sender copy",
            type: "success",
        },
        mismatched: {
            text: "✗ Message was not originally intended for this key",
            type: "error",
        },
        unchecked: {
            text: "⚠ Recipient fingerprint not checked",
            type: "warning",
        },
    },
};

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

function displayStatus(element, status) {
    element.hidden = !status;
    element.textContent = status?.text ?? "";

    element.classList.remove("success", "error", "warning");

    if (status) {
        element.classList.add(status.type);
    }
}

export function displayVerificationStatus(elements, verification) {
    for (const [name, messages] of Object.entries(VERIFICATION_MESSAGES)) {
        displayStatus(elements[name], messages[verification?.[name]]);
    }
    elements.error.textContent = verification?.error ?? "";
    elements.error.hidden = !verification?.error;

    elements.container.hidden =
        Object.keys(VERIFICATION_MESSAGES).every(
            (name) => elements[name].hidden,
        ) && elements.error.hidden;
}
