// Main UI controller for Clavimit's side panel.
// Wires up all user interactions: encrypt/decrypt buttons, RSA key
// pair generation, key file imports, and Gmail compose/secure-compose
// mode toggling. Coordinates cryptography.js (encryption/decryption),
// emailParser.js (reading/writing Gmail content), and
// messageFormat.js (wrapping/unwrapping the Clavimit message format).

import { computeFingerprint } from "./cryptography/utils.js";
import {
    getReceivedEmailText,
    setEmailText,
    getInputEmailText,
    openComposeWindow,
} from "./emailParser.js";
import {
    parseMessage,
    getFormat,
    DEFAULT_FORMAT,
} from "./messageFormats/index.js";
import { composeMessage } from "./messageFormats/messageFormat.js";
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
import { downloadPem } from "./ui/keyGeneration.js";
import {
    selectedFormatEncryption,
    populateEncryotionFormatChoices,
    resetEncryptionFormatChoice,
    applyFormat,
    updateSigningPrivateKeyVisibility,
} from "./ui/encrypt.js";

import {
    populateKeygenFormatChoices,
    selectedFormatKeygen,
    resetKeygenFormatChoice,
} from "./ui/keyGeneration.js";

const encryptStatus = document.getElementById("encryptStatus");
const decryptStatus = document.getElementById("decryptStatus");
const keyGenerationStatus = document.getElementById("keyGenerationStatus");

const decryptError = document.getElementById("decryptError");

const encryptError = document.getElementById("encryptError");
const senderPKError = document.getElementById("senderPKError");

const button = document.getElementById("enc");
const publicKeyInput = document.getElementById("publicKey");
const privateKeyInput = document.getElementById("privateKey");
const senderPublicKeyInput = document.getElementById("senderPublicKey");

const decryptButton = document.getElementById("dec");
const decryptedText = document.getElementById("decryptedText");

const encryptWithSenderKeyCheckBox = document.getElementById(
    "encryptWithSenderPublicKey",
);
const publicKeyFingerprint = document.getElementById("publicKeyFingerPrint");

// -------- Key generation
const generateRsaKeyPairButton = document.getElementById("generateKeyPair");
const generatedKeys = document.getElementById("generatedKeys");
const generatedPublicKey = document.getElementById("generatedPublicKey");
const generatedPrivateKey = document.getElementById("generatedPrivateKey");
const generatedPublicSigningKey = document.getElementById("generatedPublicSigningKey");
const generatedPrivateSigningKey = document.getElementById(
    "generatedPrivateSigningKey",
);

function applyKeyGenerationFormat(format) {
    generateRsaKeyPairButton.textContent = `Generate ${format.keyHint.algorithm} key pair`;
    generatedPublicKey.value = "";
    generatedPrivateKey.value = "";
    document.getElementById("generatePublicKeyDiv").hidden = true;
    document.getElementById("generatePrivateKeyDiv").hidden = true;
    generatedPublicSigningKey.value = "";
    generatedPrivateSigningKey.value = "";
    document.getElementById("generatePublicSigningKeyDiv").hidden = true;
    document.getElementById("generatePrivateSigningKeyDiv").hidden = true;
    clearStatus(keyGenerationStatus);
}
const formatChoiceKeyGeneration = document.getElementById(
    "formatChoiceKeyGeneration",
);
populateKeygenFormatChoices(formatChoiceKeyGeneration);

formatChoiceKeyGeneration.addEventListener("change", () =>
    applyKeyGenerationFormat(selectedFormatKeygen(formatChoiceKeyGeneration)),
);
applyKeyGenerationFormat(DEFAULT_FORMAT);

function resetGeneratedKeys() {
    generatedFormat = null;

    for (const id of [
        "generatedPublicKey",
        "generatedPrivateKey",
        "generatedPublicSigningKey",
        "generatedPrivateSigningKey",
    ]) {
        document.getElementById(id).value = "";
    }

    for (const id of [
        "generatedKeys",
        "generatedEncryptionKeys",
        "generatedSigningKeys",
        "generatePublicKeyDiv",
        "generatePrivateKeyDiv",
        "generatePublicSigningKeyDiv",
        "generatePrivateSigningKeyDiv",
    ]) {
        document.getElementById(id).hidden = true;
    }
}

function downloadKey(purpose, type, textarea, containerId) {
    if (!generatedFormat || !textarea.value) {
        return;
    }
    const scheme = purpose === "encryption"
        ? generatedFormat.encryptionScheme
        : generatedFormat.signatureScheme;

    const algorithm = scheme.algorithm.toLowerCase();
    const filename =`clavimit-${algorithm}-${purpose}-${type}.pem`;

    downloadPem(filename, textarea.value);
    textarea.value = "";
    document.getElementById(containerId).hidden = true;
}

let generatedFormat = null;
generateRsaKeyPairButton.addEventListener("click", async () => {
    const format = selectedFormatKeygen(formatChoiceKeyGeneration);
    clearStatus(keyGenerationStatus);

    generateRsaKeyPairButton.disabled = true;
    generateRsaKeyPairButton.textContent = "Generating keys…";
    try {
        const encryptionKeys = await format.encryptionScheme.generateKeyPair();
        const signingKeys = format.signatureScheme
            ? await format.signatureScheme.generateKeyPair()
            : null;
        resetGeneratedKeys();

        generatedPublicKey.value = encryptionKeys.publicKey;
        generatedPrivateKey.value = encryptionKeys.privateKey;

        document.getElementById("generatedKeys").hidden = false;
        document.getElementById("generatedEncryptionKeys").hidden = false;
        document.getElementById("generatePublicKeyDiv").hidden = false;
        document.getElementById("generatePrivateKeyDiv").hidden = false;

        if (signingKeys) {
            generatedPublicSigningKey.value = signingKeys.publicKey;
            generatedPrivateSigningKey.value = signingKeys.privateKey;
            document.getElementById("generatedSigningKeys").hidden = false;
            document.getElementById("generatePublicSigningKeyDiv").hidden = false;
            document.getElementById("generatePrivateSigningKeyDiv").hidden = false;
        }

        generatedFormat = format;
        setStatus(keyGenerationStatus, "✓ Keys generated", true);
    } catch (error) {
        console.error("Key generation failed:", error);

        setStatus(
            keyGenerationStatus,
            "Could not generate the keys.",
            false,
        );
    } finally {
        generateRsaKeyPairButton.disabled = false;
        generateRsaKeyPairButton.textContent = "Generate keys";
    }
});

document.getElementById("downloadPublicKey").addEventListener("click", () => {
    downloadKey(
        "encryption",
        "public",
        generatedPublicKey,
        "generatePublicKeyDiv"
    );
});

document.getElementById("downloadPrivateKey").addEventListener("click", () => {
    downloadKey(
        "encryption",
        "private",
        generatedPrivateKey,
        "generatePrivateKeyDiv"
    );
});

document.getElementById("downloadPublicSigningKey").addEventListener("click", () => {
    downloadKey(
        "signing",
        "public",
        generatedPublicSigningKey,
        "generatePublicSigningKeyDiv"
    );
});

document.getElementById("downloadPrivateSigningKey").addEventListener("click", () => {
    downloadKey(
        "signing",
        "private",
        generatedPrivateSigningKey,
        "generatePrivateSigningKeyDiv"
    );
});
// --------

// Emails writing modes
const secureCompose = document.getElementById("secureCompose");
const secureMessageInput = document.getElementById("secureMessage");
const secureComposeDiv = document.getElementById("secureComposeDiv");
secureCompose.addEventListener("change", () => {
    secureComposeDiv.hidden = !secureCompose.checked;
});

gmailCompose.addEventListener("change", () => {
    secureComposeDiv.hidden = !secureCompose.checked;
});
//

// Email decryption
const privateKeyFile = document.getElementById("privateKeyFile");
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

const decryptCard = document.getElementById("decryptCard");
const signingPublicKeyContainer = document.getElementById(
    "signingPublicKeyContainer",
);
decryptCard.addEventListener("toggle", async () => {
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

const copyDecryptedTextButton = document.getElementById("copyDecryptedText");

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

// Email encryption
const publicKeyFile = document.getElementById("publicKeyFile");
const senderPublicKeyFile = document.getElementById("senderPublicKeyFile");

let formatChoice = document.getElementById("formatChoice");
populateEncryotionFormatChoices(formatChoice);

const keyHintText = document.getElementById("publicKeyHint");
const senderKeyHintText = document.getElementById("senderPublicKeyHint");

formatChoice.addEventListener("change", (e) => {
    if (e.target.name !== "messageFormat") return;
    const format = getFormat(Number(e.target.value));
    applyFormat(
        format,
        [publicKeyInput, senderPublicKeyInput],
        keyHintText,
        senderKeyHintText,
    );
    updateSigningPrivateKeyVisibility(signingPrivateKeyContainer, format);
});

const signingPrivateKeyContainer = document.getElementById(
    "signingPrivateKeyContainer",
);

applyFormat(
    DEFAULT_FORMAT,
    [publicKeyInput, senderPublicKeyInput],
    keyHintText,
    senderKeyHintText,
);

encryptWithSenderKeyCheckBox.addEventListener("change", () => {
    const encryptWithSenderKeyDiv = document.getElementById(
        "encryptWithSenderPublicKeyDiv",
    );
    encryptWithSenderKeyDiv.hidden = !encryptWithSenderKeyCheckBox.checked;
});

publicKeyFile.addEventListener("change", async () => {
    clearParagraphError(encryptError);
    const file = publicKeyFile.files[0];
    if (!file) return;
    try {
        const text = await file.text();
        if (!text) return;
        publicKeyInput.value = text;
        publicKeyInput.dispatchEvent(new Event("input", { bubbles: true }));
    } catch (error) {
        console.error("Could not read public key file:", error);
        showParagraphError(
            encryptError,
            "Could not read the selected public key file.",
        );
    }
});

senderPublicKeyFile.addEventListener("change", async () => {
    const file = senderPublicKeyFile.files[0];
    if (!file) {
        return;
    }
    const text = await file.text();
    senderPublicKeyInput.value = text;
    senderPublicKeyInput.dispatchEvent(new Event("input", { bubbles: true }));
});

senderPublicKeyInput.addEventListener("input", async () => {
    clearParagraphError(senderPKError);
    const formatter = selectedFormatEncryption(formatChoice);
    const text = senderPublicKeyInput.value;
    if (!text.trim()) return;

    let key;
    try {
        key = await formatter.encryptionScheme.importPublicKey(text);
        if (senderPublicKeyInput.value !== text) return;
    } catch (error) {
        if (senderPublicKeyInput.value !== text) return;
        console.log("Invalid or incomplete public key:", error);
        showParagraphError(senderPKError, "Could not import public key.");
        return;
    }
    try {
        formatter.encryptionScheme.validatePublicKey(key);
    } catch (error) {
        if (senderPublicKeyInput.value !== text) return;

        console.error("Public key import or validation failed:", error);
        if (error instanceof ClavimitError) {
            showParagraphError(senderPKError, error.message);
        } else {
            showParagraphError(
                senderPKError,
                "Could not import or validate public key.",
            );
        }
    }
});

publicKeyInput.addEventListener("input", async () => {
    clearParagraphError(encryptError);
    publicKeyFingerprint.textContent = "";
    publicKeyFingerprint.hidden = true;
    const text = publicKeyInput.value;
    if (!text.trim()) return;

    let key;
    let formatter;
    try {
        formatter = selectedFormatEncryption(formatChoice);
        key = await formatter.encryptionScheme.importPublicKey(text);
        if (publicKeyInput.value !== text) return;
    } catch (error) {
        if (publicKeyInput.value !== text) return;
        console.log("Invalid or incomplete public key:", error);
        showParagraphError(encryptError, "Could not import public key.");
        return;
    }
    try {
        formatter.encryptionScheme.validatePublicKey(key);
        try {
            const fingerprint = await computeFingerprint(key);
            if (publicKeyInput.value !== text) return;
            publicKeyFingerprint.textContent = `SHA-256 fingerprint: ${fingerprint}`;
            publicKeyFingerprint.hidden = false;
        } catch (error) {
            if (publicKeyInput.value !== text) return;
            console.log("Invalid or incomplete public key:", error);
            showParagraphError(
                encryptError,
                "Could not compute the fingerprint. Please check that the public key is valid.",
            );
        }
    } catch (error) {
        if (publicKeyInput.value !== text) return;
        console.error("Public key import or validation failed:", error);
        if (error instanceof ClavimitError) {
            showParagraphError(encryptError, error.message);
        } else {
            showParagraphError(
                encryptError,
                "Could not import or validate public key.",
            );
        }
    }
});

button.addEventListener("click", async () => {
    clearParagraphError(encryptError);
    clearStatus(encryptStatus);
    clearParagraphError(senderPKError);
    try {
        const publicKey = publicKeyInput.value.trim();
        if (!publicKey) {
            throw new ClavimitError(
                "EMPTY_PUBLIC_KEY",
                "Please enter the recipient's public key.",
            );
        }

        let senderPublicKey = null;
        if (encryptWithSenderKeyCheckBox.checked) {
            senderPublicKey = senderPublicKeyInput.value.trim();

            if (!senderPublicKey) {
                throw new ClavimitError(
                    "EMPTY_SENDER_PUBLIC_KEY",
                    "Please enter the sender's public key.",
                );
            }
        }
        let text;
        if (secureCompose.checked) {
            text = secureMessageInput.value;
            const opened = await openComposeWindow();

            if (!opened) {
                throw new ClavimitError(
                    "COMPOSE_NOT_FOUND",
                    "Clavimit could not open a Gmail compose window.",
                );
            }
        } else {
            text = await getInputEmailText();
        }

        if (!text?.trim()) {
            throw new ClavimitError(
                "EMPTY_MESSAGE",
                "No message to encrypt provided.",
            );
        }
        const formatter = selectedFormatEncryption(formatChoice);
        const enc = await formatter.encryptMessage(
            text,
            publicKey,
            senderPublicKey,
        );
        const message = composeMessage(enc);
        await setEmailText(message);
        setStatus(
            encryptStatus,
            "✓ Encrypted message inserted into Gmail",
            true,
        );
    } catch (error) {
        console.error("Encryption error:", error);

        if (error instanceof ClavimitError) {
            showParagraphError(encryptError, error.message);
        } else {
            showParagraphError(
                encryptError,
                "Something unexpected went wrong.",
            );
        }
    } finally {
        button.disabled = false;
        button.textContent = "Encrypt Email";
        publicKeyInput.value = "";
        publicKeyFile.value = "";
        publicKeyFingerprint.textContent = "";
        publicKeyFingerprint.hidden = true;
        if (senderPublicKeyInput.value) {
            senderPublicKeyInput.value = "";
            senderPublicKeyFile.value = "";
        }
        resetEncryptionFormatChoice(formatChoice);
    }
});
