import { computeFingerprint } from "./cryptography/utils.js";
import { getReceivedEmailText } from "./emailParser.js";
import { parseMessage } from "./messageFormats/index.js";
import { ClavimitError } from "./exeptions.js";
import {
    checkPrivateKeyShape,
    updateSigningPublicKeyVisibility,
    displayVerificationStatus,
} from "./ui/decryption.js";
import {
    setStatus,
    clearStatus,
    showParagraphError,
    clearParagraphError,
} from "./ui/dom.js";
import { keyFileParser } from "./ui/common.js";

const decryptError = document.getElementById("decryptError");
const privateKeyInput = document.getElementById("privateKey");
const decryptStatus = document.getElementById("decryptStatus");
const decryptButton = document.getElementById("dec");
const decryptedText = document.getElementById("decryptedText");
const privateKeyFile = document.getElementById("privateKeyFile");
const decryptCard = document.getElementById("decryptCard");
const signingPublicKeyContainer = document.getElementById(
    "signingPublicKeyContainer",
);
const decryptionResultArea = document.getElementById("decryptionResultArea");
const copyDecryptedTextButton = document.getElementById("copyDecryptedText");
const signingPublicFile = document.getElementById("signingPublicFile");
const signingPublicKeyInput = document.getElementById("signingPublicKeyInput");
const signingPublicKeyError = document.getElementById("signingPublicKeyError");
const signingPublicKeyFingerPrint = document.getElementById(
    "signingPublicKeyFingerPrint",
);
const verificationElements = {
    container: document.getElementById("verificationStatus"),
    signature: document.getElementById("signatureStatus"),
    senderFingerprint: document.getElementById("senderFingerprintStatus"),
    recipientFingerprint: document.getElementById("recipientFingerprintStatus"),
    error: document.getElementById("verificationError"),
};
const verifySignature = document.getElementById("verifySignature");
const signingPublicKeyFields = document.getElementById(
    "signingPublicKeyFields",
);

// ------  Utils funcs ------
async function detectPrivateKeyHint(format) {
    try {
        const hint = `Paste your ${format.keyHint.algorithm} private key in ${format.keyHint.privateEncoding} format, or load it from a file.`;
        return hint;
    } catch (error) {
        console.error(error);
        return "Paste your private key in PEM/PKCS#8 format or load it from a file.";
    }
}

async function detectFormat() {
    const text = await getReceivedEmailText();
    return parseMessage(text).format;
}

function clearDecryptionResult() {
    clearStatus(decryptStatus);
    clearParagraphError(decryptError);
    decryptedText.value = "";
    decryptionResultArea.hidden = true;
}

function clearPublicKeyFingerprint() {
    signingPublicKeyFingerPrint.textContent = "";
    signingPublicKeyFingerPrint.hidden = true;
}

function clearDecryptionKeys() {
    privateKeyInput.value = "";
    privateKeyFile.value = "";
    signingPublicFile.value = "";
    signingPublicKeyInput.value = "";

    clearPublicKeyFingerprint();
}

async function resetDecryptionCard() {
    clearDecryptionResult();
    clearDecryptionKeys();
    const format = await detectFormat();
    const privateKeyHint = document.getElementById("privateKeyHint");
    if (decryptCard.open) {
        const hint = await detectPrivateKeyHint(format);
        privateKeyHint.textContent = hint;
    }
    updateSigningPublicKeyVisibility(signingPublicKeyContainer, format);
}

function updateVerificationKeyVisibility() {
    const enabled = verifySignature.checked;

    signingPublicKeyFields.hidden = !enabled;
    signingPublicKeyInput.required = enabled;
}
// ------

// ------ Listeners ------
verifySignature.addEventListener("change", updateVerificationKeyVisibility);

decryptCard.addEventListener("toggle", async () => await resetDecryptionCard());

privateKeyFile.addEventListener("change", async () => {
    await keyFileParser(
        privateKeyFile,
        privateKeyInput,
        decryptError,
        "private",
    );
});

signingPublicFile.addEventListener("change", async () => {
    await keyFileParser(
        signingPublicFile,
        signingPublicKeyInput,
        signingPublicKeyError,
        "public",
    );
});

signingPublicKeyInput.addEventListener("input", async () => {
    clearParagraphError(signingPublicKeyError);
    clearPublicKeyFingerprint();
    const text = signingPublicKeyInput.value;
    if (!text.trim()) return;
    let formatter;
    let key;
    try {
        formatter = await detectFormat();

        key = await formatter.signatureScheme.importPublicKey(text);
    } catch {
        if (signingPublicKeyInput.value !== text) return;
        showParagraphError(
            signingPublicKeyError,
            "Could not import public key.",
        );
        return;
    }
    try {
        formatter.signatureScheme.validatePublicKey(key);
    } catch (error) {
        if (signingPublicKeyInput.value !== text) return;
        if (!(error instanceof ClavimitError)) {
            console.error(
                "Unexpected signing key validation error:",
                error.name,
            );
        }
        showParagraphError(
            signingPublicKeyError,
            "Signing public key did not pass validation",
        );
        return;
    }
    try {
        const fingerprint = await computeFingerprint(key);
        if (signingPublicKeyInput.value !== text) return;
        signingPublicKeyFingerPrint.textContent = `SHA-256 fingerprint: ${fingerprint}`;

        signingPublicKeyFingerPrint.hidden = false;
    } catch (error) {
        if (signingPublicKeyInput.value !== text) return;

        if (error instanceof ClavimitError) {
            showParagraphError(signingPublicKeyError, error.message);
        } else {
            console.error("Fingerprint computation failed:", error.name);
            showParagraphError(
                signingPublicKeyError,
                "Could not compute the public key fingerprint.",
            );
        }
    }
});

privateKeyInput.addEventListener("input", async () => {
    clearParagraphError(decryptError);
    const pem = privateKeyInput.value.trim();
    if (!pem) return;
    const problem = checkPrivateKeyShape(pem);
    if (problem) showParagraphError(decryptError, problem);
    try {
        const text = await getReceivedEmailText();
        parseMessage(text);
    } catch (error) {
        console.error(
            "Unexpected error detecting the message format:",
            error.name,
        );
    }
});

copyDecryptedTextButton.addEventListener("click", async () => {
    await navigator.clipboard.writeText(decryptedText.value);
});

decryptButton.addEventListener("click", async () => {
    decryptButton.disabled = true;
    decryptButton.textContent = "Decrypting...";
    clearParagraphError(decryptError);
    document.getElementById("decryptionResultArea").hidden = true;
    clearStatus(decryptStatus);
    try {
        const privateKey = privateKeyInput.value.trim();
        if (!privateKey) {
            throw new ClavimitError(
                "EMPTY_PRIVATE_KEY",
                "Please enter your private key.",
            );
        }
        const text = await getReceivedEmailText();
        const parsed = parseMessage(text);
        const formatter = parsed.format;
        const decrypted = await formatter.decryptMessage({
            message: parsed.message,
            privateKeyPem: privateKey,
            publicSigningKeyPem: signingPublicKeyInput.value,
        });
        decryptedText.value = decrypted.plaintext;
        displayVerificationStatus(verificationElements, decrypted.verification);
        document.getElementById("decryptionResultArea").hidden = false;
        setStatus(decryptStatus, "✓ Message decrypted", true);
    } catch (error) {
        if (error instanceof ClavimitError) {
            showParagraphError(decryptError, error.message);
        } else {
            console.error("Unexpected decryption error:", error.name);
            showParagraphError(
                decryptError,
                "Something went wrong while decrypting the message.",
            );
        }
    } finally {
        decryptButton.disabled = false;
        decryptButton.textContent = "Decrypt Email";
        clearDecryptionKeys();
    }
});
