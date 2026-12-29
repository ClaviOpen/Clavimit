import {
    selectedFormat,
    populateFormatChoices,
    resetFormatChoice,
} from "./common.js";

export function selectedFormatEncryption(formatChoiceElement) {
    return selectedFormat(formatChoiceElement, "messageFormat");
}

export function populateEncryotionFormatChoices(formatChoice) {
    return populateFormatChoices(formatChoice, "messageFormat");
}

export function resetEncryptionFormatChoice(formatChoice) {
    const defaultRadio = resetFormatChoice(formatChoice, "messageFormat");
    formatChoice
        .querySelectorAll(".recommended-badge")
        .forEach((badge) => badge.remove());

    const badge = document.createElement("span");
    badge.className = "recommended-badge";
    badge.textContent = "Recommended";

    defaultRadio.closest("label").appendChild(badge);
}

export function applyFormat(format, pks, keyHintText, senderKeyHintText) {
    keyHintText.textContent = `Paste the recipient's ${format.keyHint.algorithm} public key in ${format.keyHint.publicEncoding} format or load it from a file.`;
    senderKeyHintText.textContent = `Paste your own ${format.keyHint.algorithm} public key in ${format.keyHint.publicEncoding} format or load it from a file.`;
    revalidatePublicKeys(pks);
}

function revalidatePublicKeys(pks) {
    for (const input of pks) {
        if (input.value.trim()) input.dispatchEvent(new Event("input"));
    }
}

export function updateSigningPrivateKeyVisibility(
    signingPrivateKeyDiv,
    format,
) {
    signingPrivateKeyDiv.hidden = !format.signatureScheme;
}
