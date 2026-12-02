import {
    getFormat,
    DEFAULT_FORMAT,
    availableFormats,
} from "../messageFormats/index.js";

export function selectedFormat(formatChoiceElement) {
    const checked = formatChoiceElement.querySelector(
        'input[name="messageFormat"]:checked',
    );
    if (!checked) {
        throw new ClavimitError(
            "NO_FORMAT_SELECTED",
            "Please select a message format.",
        );
    }
    return getFormat(Number(checked.value));
}

export function resetFormatChoice(formatChoiceElement) {
    const defaultRadio = formatChoiceElement.querySelector(
        `input[name="messageFormat"][value="${DEFAULT_FORMAT.version}"]`,
    );
    defaultRadio.checked = true;
}

export function populateFormatChoices(formatChoice) {
    for (const format of availableFormats()) {
        const label = document.createElement("label");
        label.className = "compose-option";

        const radio = document.createElement("input");
        radio.type = "radio";
        radio.name = "messageFormat";
        radio.value = String(format.version);
        radio.checked = format === DEFAULT_FORMAT;

        const text = document.createElement("span");
        const name = document.createElement("strong");
        name.textContent = `Version ${format.version}`;
        const detail = document.createElement("small");
        detail.textContent = format.label;
        text.append(name, detail);

        label.append(radio, text);
        formatChoice.append(label);
    }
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
