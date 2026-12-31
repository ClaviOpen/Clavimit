import { ClavimitError } from "../exeptions.js";
import {
    getFormat,
    DEFAULT_FORMAT,
    availableFormats,
} from "../messageFormats/index.js";
import { clearParagraphError, showParagraphError } from "./dom.js";

export function selectedFormat(formatChoiceElement, radioName) {
    const checked = formatChoiceElement.querySelector(
        `input[name="${radioName}"]:checked`,
    );
    if (!checked) {
        throw new ClavimitError(
            "NO_FORMAT_SELECTED",
            "Please select a message format.",
        );
    }
    return getFormat(Number(checked.value));
}

export function resetFormatChoice(formatChoiceElement, radioName) {
    const defaultRadio = formatChoiceElement.querySelector(
        `input[name="${radioName}"][value="${DEFAULT_FORMAT.version}"]`,
    );
    defaultRadio.checked = true;
    return defaultRadio;
}

export function populateFormatChoices(formatChoice, radioName) {
    for (const format of availableFormats()) {
        const label = document.createElement("label");
        label.className = "compose-option";

        const radio = document.createElement("input");
        radio.type = "radio";
        radio.name = radioName;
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

export async function keyFileParser(
    keyElement,
    keyInputElement,
    errorElement,
    keyType,
) {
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
        console.error(`Could not read ${keyType} key file:`, error);
        showParagraphError(
            errorElement,
            `Could not read the selected ${keyType} key file.`,
        );
    }
}
