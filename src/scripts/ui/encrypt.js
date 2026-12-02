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
