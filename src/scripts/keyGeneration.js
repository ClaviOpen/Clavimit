import { DEFAULT_FORMAT } from "./messageFormats/index.js";
import { setStatus, clearStatus } from "./ui/dom.js";
import {
    populateKeygenFormatChoices,
    selectedFormatKeygen,
} from "./ui/keyGeneration.js";

import { downloadPem } from "./ui/keyGeneration.js";

const keyGenerationStatus = document.getElementById("keyGenerationStatus");

const generateRsaKeyPairButton = document.getElementById("generateKeyPair");
const generatedPublicKey = document.getElementById("generatedPublicKey");
const generatedPrivateKey = document.getElementById("generatedPrivateKey");
const generatedPublicSigningKey = document.getElementById(
    "generatedPublicSigningKey",
);
const generatedPrivateSigningKey = document.getElementById(
    "generatedPrivateSigningKey",
);
const formatChoiceKeyGeneration = document.getElementById(
    "formatChoiceKeyGeneration",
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
    const scheme =
        purpose === "encryption"
            ? generatedFormat.encryptionScheme
            : generatedFormat.signatureScheme;

    const algorithm = scheme.algorithm.toLowerCase();
    const filename = `clavimit-${algorithm}-${purpose}-${type}.pem`;

    downloadPem(filename, textarea.value);
    textarea.value = "";
    document.getElementById(containerId).hidden = true;
}

populateKeygenFormatChoices(formatChoiceKeyGeneration);
applyKeyGenerationFormat(DEFAULT_FORMAT);

formatChoiceKeyGeneration.addEventListener("change", () =>
    applyKeyGenerationFormat(selectedFormatKeygen(formatChoiceKeyGeneration)),
);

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
            document.getElementById("generatePublicSigningKeyDiv").hidden =
                false;
            document.getElementById("generatePrivateSigningKeyDiv").hidden =
                false;
        }

        generatedFormat = format;
        setStatus(keyGenerationStatus, "✓ Keys generated", true);
    } catch (error) {
        console.error("Key generation failed:", error);

        setStatus(keyGenerationStatus, "Could not generate the keys.", false);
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
        "generatePublicKeyDiv",
    );
});

document.getElementById("downloadPrivateKey").addEventListener("click", () => {
    downloadKey(
        "encryption",
        "private",
        generatedPrivateKey,
        "generatePrivateKeyDiv",
    );
});

document
    .getElementById("downloadPublicSigningKey")
    .addEventListener("click", () => {
        downloadKey(
            "signing",
            "public",
            generatedPublicSigningKey,
            "generatePublicSigningKeyDiv",
        );
    });

document
    .getElementById("downloadPrivateSigningKey")
    .addEventListener("click", () => {
        downloadKey(
            "signing",
            "private",
            generatedPrivateSigningKey,
            "generatePrivateSigningKeyDiv",
        );
    });
