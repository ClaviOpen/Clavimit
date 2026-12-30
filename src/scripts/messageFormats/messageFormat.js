// Clavimit message wire format.
// Serializes encrypted payloads into the "-----BEGIN/END CLAVIMIT
// MAIL-----" text block embedded in Gmail messages, and parses/
// validates that format back into structured data on decryption.
// Used by content.js between cryptography.js (raw encrypted data)
// and emailParser.js (Gmail text content).

import { MESSAGE_BEGIN, MESSAGE_END } from "../config.js";

export function serializeMessage(message) {
    return JSON.stringify(message);
}

export function composeMessage(payload) {
    return `${MESSAGE_BEGIN}

${serializeMessage(payload)}

${MESSAGE_END}`;
}

export class MessageFormat {
    constructor({
        version,
        encryptionScheme,
        signatureScheme,
        label,
        keyHint,
    }) {
        if (new.target === MessageFormat) {
            throw new TypeError("MessageFormat is abstract; subclass it.");
        }
        this.version = version;
        this.encryptionScheme = encryptionScheme;
        this.signatureScheme = signatureScheme;
        this.label = label;
        this.keyHint = keyHint;
        Object.freeze(this);
    }

    encryptMessage(message, publicKeyPem, senderPublicKeyPem) {}

    decryptMessage(message, privateKeyPem) {}

    validateMessage(message) {}
}
