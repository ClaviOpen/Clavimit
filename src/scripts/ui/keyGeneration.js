import {
    selectedFormat,
    populateFormatChoices,
    resetFormatChoice,
} from "./common.js";

export function selectedFormatKeygen(formatChoiceElement) {
    return selectedFormat(formatChoiceElement, "keyGenerationFormat");
}

export function populateKeygenFormatChoices(formatChoice) {
    return populateFormatChoices(formatChoice, "keyGenerationFormat");
}

export function resetKeygenFormatChoice(formatChoice) {
    return resetFormatChoice(formatChoice, "keyGenerationFormat");
}

export function downloadPem(filename, pem) {
    const blob = new Blob([pem], { type: "application/x-pem-file" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.click();
    URL.revokeObjectURL(url);
}
