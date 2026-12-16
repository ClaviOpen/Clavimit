import { computeFingerprint } from "./cryptography/utils.js";
import {
    setEmailText,
    getInputEmailText,
    openComposeWindow,
} from "./emailParser.js";
import { getFormat, DEFAULT_FORMAT } from "./messageFormats/index.js";
import { composeMessage } from "./messageFormats/messageFormat.js";
import { ClavimitError } from "./exeptions.js";
import {
    setStatus,
    clearStatus,
    showParagraphError,
    clearParagraphError,
} from "./ui/dom.js";
import {
    selectedFormatEncryption,
    populateEncryotionFormatChoices,
    resetEncryptionFormatChoice,
    applyFormat,
    updateSigningPrivateKeyVisibility,
} from "./ui/encrypt.js";

// ------ DOM references ------
const button = document.getElementById("enc");
const publicKeyInput = document.getElementById("publicKey");
const encryptError = document.getElementById("encryptError");
const senderPKError = document.getElementById("senderPKError");
const senderPublicKeyInput = document.getElementById("senderPublicKey");

const encryptStatus = document.getElementById("encryptStatus");

const encryptWithSenderKeyCheckBox = document.getElementById(
    "encryptWithSenderPublicKey",
);
const publicKeyFingerprint = document.getElementById("publicKeyFingerPrint");

const secureCompose = document.getElementById("secureCompose");
const secureMessageInput = document.getElementById("secureMessage");
const secureComposeDiv = document.getElementById("secureComposeDiv");
const gmailCompose = document.getElementById("gmailCompose");
const encryptWithSenderKeyDiv = document.getElementById(
    "encryptWithSenderPublicKeyDiv",
);
const encryptCard = document.getElementById("encryptCard");

const signingPrivateKeyInput = document.getElementById("signingPrivateKey");
const signingPrivateKeyFile = document.getElementById("signingPrivateKeyFile");
const signingSKError = document.getElementById("signingSKError");
const keyHintText = document.getElementById("publicKeyHint");
const senderKeyHintText = document.getElementById("senderPublicKeyHint");
const signingPrivateKeyContainer = document.getElementById(
    "signingPrivateKeyContainer",
);
const publicKeyFile = document.getElementById("publicKeyFile");
const senderPublicKeyFile = document.getElementById("senderPublicKeyFile");

// ------

// ------  Utils funcs ------
function clearEncryptionStatus() {
    clearStatus(encryptStatus);
    clearParagraphError(encryptError);
    clearParagraphError(senderPKError);
}

function clearPublicKeyFingerprint() {
    publicKeyFingerprint.textContent = "";
    publicKeyFingerprint.hidden = true;
}

function clearEncryptionKeys() {
    publicKeyInput.value = "";
    publicKeyFile.value = "";

    senderPublicKeyInput.value = "";
    senderPublicKeyFile.value = "";

    signingPrivateKeyInput.value = "";
    signingPrivateKeyFile.value = "";

    clearPublicKeyFingerprint();
}

function resetEncryptionCard() {
    clearEncryptionStatus();
    clearEncryptionKeys();

    secureMessageInput.value = "";

    encryptWithSenderKeyCheckBox.checked = false;
    encryptWithSenderKeyDiv.hidden = true;

    secureComposeDiv.hidden = false;
    updateComposeModeVisibility();

    resetEncryptionFormatChoice(formatChoice);

    const format = selectedFormatEncryption(formatChoice);

    applyFormat(
        format,
        [publicKeyInput, senderPublicKeyInput],
        keyHintText,
        senderKeyHintText,
    );

    updateSigningPrivateKeyVisibility(signingPrivateKeyContainer, format);
}

function updateComposeModeVisibility() {
    secureComposeDiv.hidden = !secureCompose.checked;
}

function updateSenderKeyVisibility() {
    encryptWithSenderKeyDiv.hidden = !encryptWithSenderKeyCheckBox.checked;
}

function applyEncryptionFormat(format) {
    applyFormat(
        format,
        [publicKeyInput, senderPublicKeyInput],
        keyHintText,
        senderKeyHintText,
    );

    updateSigningPrivateKeyVisibility(signingPrivateKeyContainer, format);
}

async function publicKeyFileParser(keyElement, keyInputElement, errorElement) {
    clearParagraphError(errorElement);
    const file = keyElement.files[0];
    if (!file) return;
    try {
        const text = await file.text();
        if (keyElement.files[0] !== file) return;
        if (!text) return;
        keyInputElement.value = text;
        keyInputElement.dispatchEvent(new Event("input", { bubbles: true }));
    } catch (error) {
        console.error("Could not read public key file:", error);
        showParagraphError(
            errorElement,
            "Could not read the selected public key file.",
        );
    }
}

async function privateKeyFileParser(keyElement, keyInputElement, errorElement) {
    clearParagraphError(errorElement);
    const file = keyElement.files[0];
    if (!file) return;
    try {
        const text = await file.text();
        if (keyElement.files[0] !== file) return;
        if (!text) return;
        keyInputElement.value = text;
        keyInputElement.dispatchEvent(new Event("input", { bubbles: true }));
    } catch (error) {
        console.error("Could not read pribate key file:", error);
        showParagraphError(
            errorElement,
            "Could not read the selected pribate key file.",
        );
    }
}
// ------

// ------  Inits ------
let formatChoice = document.getElementById("formatChoice");

applyEncryptionFormat(DEFAULT_FORMAT);
populateEncryotionFormatChoices(formatChoice);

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

// ---------------

// ------ Listeners ------
secureCompose.addEventListener("change", updateComposeModeVisibility);
gmailCompose.addEventListener("change", updateComposeModeVisibility);

encryptCard.addEventListener("toggle", resetEncryptionCard);

encryptWithSenderKeyCheckBox.addEventListener(
    "change",
    () => updateSenderKeyVisibility,
);

publicKeyFile.addEventListener("change", async () => {
    await publicKeyFileParser(publicKeyFile, publicKeyInput, encryptError);
});

senderPublicKeyFile.addEventListener("change", async () => {
    await publicKeyFileParser(
        senderPublicKeyFile,
        senderPublicKeyInput,
        senderPKError,
    );
});

signingPrivateKeyFile.addEventListener("change", async () => {
    await privateKeyFileParser(
        signingPrivateKeyFile,
        signingPrivateKeyInput,
        signingSKError,
    );
});

signingPrivateKeyInput.addEventListener("input", async () => {
    clearParagraphError(signingSKError);
    const formatter = selectedFormatEncryption(formatChoice);
    if (!formatter.signatureScheme) {
        showParagraphError(
            signingSKError,
            "Message format does support signatures.",
        );
        return;
    }
    const text = senderPublicKeyInput.value;
    if (!text.trim()) return;

    let key;
    try {
        key = await formatter.signatureScheme.importPrivateKey(text);
        if (signingPrivateKeyInput.value !== text) return;
    } catch (error) {
        if (signingPrivateKeyInput.value !== text) return;
        console.error("Invalid or incomplete private key:", error);
        showParagraphError(signingSKError, "Could not import private key.");
        return;
    }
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
        console.error("Invalid or incomplete public key:", error);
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
    clearPublicKeyFingerprint();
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
    clearEncryptionStatus();
    button.disabled = true;
    button.textContent = "Encrypting...";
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
        clearEncryptionKeys();
    }
});

// ------
