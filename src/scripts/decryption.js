// Main UI controller for Clavimit's side panel.
// Wires up all user interactions: encrypt/decrypt buttons, RSA key
// pair generation, key file imports, and Gmail compose/secure-compose
// mode toggling. Coordinates cryptography.js (encryption/decryption),
// emailParser.js (reading/writing Gmail content), and
// messageFormat.js (wrapping/unwrapping the Clavimit message format).

import { getReceivedEmailText } from "./emailParser.js";
import { parseMessage } from "./messageFormats/index.js";
import { ClavimitError } from "./exeptions.js";
import {
    checkPrivateKeyShape,
    updateSigningPublicKeyVisibility,
} from "./ui/decryption.js";
import {
    setStatus,
    clearStatus,
    showParagraphError,
    clearParagraphError,
} from "./ui/dom.js";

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

// ------  Utils funcs ------
async function detectPrivateKeyHint(format) {
    try {
        const hint = `Paste your ${format.keyHint.algorithm} private key in ${format.keyHint.privateEncoding} format, or load it from a file.`;
        return hint;
    } catch (error) {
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

// ------

// ------ Listeners ------
decryptCard.addEventListener("toggle", async () => {
    clearDecryptionResult();
    const format = await detectFormat();
    const privateKeyHint = document.getElementById("privateKeyHint");
    if (decryptCard.open) {
        const hint = await detectPrivateKeyHint(format);
        privateKeyHint.textContent = hint;
    }
    updateSigningPublicKeyVisibility(signingPublicKeyContainer, format);
});

privateKeyFile.addEventListener("change", async () => {
    const file = privateKeyFile.files[0];
    if (!file) {
        return;
    }
    const text = await file.text();
    privateKeyInput.value = text;
    privateKeyInput.dispatchEvent(new Event("input", { bubbles: true }));
});

privateKeyInput.addEventListener("input", () => {
    clearParagraphError(decryptError);
    const pem = privateKeyInput.value.trim();
    if (!pem) return;
    const problem = checkPrivateKeyShape(pem);
    if (problem) showParagraphError(decryptError, problem);
});

copyDecryptedTextButton.addEventListener("click", async () => {
    await navigator.clipboard.writeText(decryptedText.value);
});

decryptButton.addEventListener("click", async () => {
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
        const plaintext = await formatter.decryptMessage(
            parsed.message,
            privateKey,
        );
        decryptedText.value = plaintext;
        document.getElementById("decryptionResultArea").hidden = false;
        setStatus(decryptStatus, "✓ Message decrypted", true);
    } catch (error) {
        console.error("Decryption error:", error);

        if (error instanceof ClavimitError) {
            showParagraphError(decryptError, error.message);
        } else {
            showParagraphError(
                decryptError,
                "Something went wrong while decrypting the message.",
            );
        }
    } finally {
        decryptButton.disabled = false;
        decryptButton.textContent = "Decrypt Email";
        privateKeyInput.value = "";
        privateKeyFile.value = "";
    }
});
