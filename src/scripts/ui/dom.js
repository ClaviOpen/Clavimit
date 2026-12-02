export function showParagraphError(element, message) {
    element.textContent = message;
    element.hidden = false;
}

export function clearParagraphError(element) {
    element.textContent = "";
    element.hidden = true;
}

export function setStatus(element, message, success = false) {
    element.textContent = message;
    element.hidden = false;
    element.classList.toggle("operation-status--success", success);
}

export function clearStatus(element) {
    element.textContent = "";
    element.hidden = true;
    element.classList.remove("operation-status--success");
}
