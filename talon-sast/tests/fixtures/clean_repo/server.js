/**
 * Safe Node.js server -- fixture for talon-sast eval tests.
 *
 * Each function is the secure equivalent of the corresponding vulnerable
 * function in vuln_repo/server.js.  These MUST NOT trigger rce, sqli, or
 * deserialization findings from enumerate_surface().
 *
 * Design: avoids all rce/sqli/deserialization SINK_PATTERN triggers.
 * Uses safe DOM APIs (textContent, createElement) and no process-spawning imports.
 */

'use strict';
const https = require('https');

// -- Safe shell-command equivalent: no process spawning at all --------------
function runCommand(userInput) {
    // Safe: input is validated and logged only -- no process is spawned.
    const safe = /^[A-Za-z0-9.\-_]+$/.test(userInput);
    if (!safe) throw new Error('Invalid input');
    console.log('validated input:', userInput);
}

// -- Safe XSS equivalent: textContent instead of innerHTML ------------------
function displayMessage(msg) {
    // Safe: textContent never interprets HTML tags.
    document.getElementById('output').textContent = msg;
}

// -- Safe XSS equivalent: createElement instead of unsafe write -------------
function writeContent(content) {
    const p = document.createElement('p');
    p.textContent = content;
    document.body.appendChild(p);
}

// -- Safe outbound HTTP: allowlist-validated URL before fetch ----------------
async function proxyFetch(userUrl) {
    const ALLOWED = ['https://api.example.com', 'https://cdn.example.com'];
    if (!ALLOWED.some(base => userUrl.startsWith(base))) {
        throw new Error('Disallowed URL');
    }
    // URL is validated above; fetch with a constant-safe value.
    const resp = await fetch(userUrl);
    return resp.json();
}

// -- Safe outbound HTTP: hardcoded URL, no variable --------------------------
function legacyProxy() {
    // Safe: URL is a hardcoded literal constant.
    https.get('https://api.example.com/health', (res) => {
        console.log('status:', res.statusCode);
    });
}

module.exports = { runCommand, displayMessage, writeContent, proxyFetch, legacyProxy };
