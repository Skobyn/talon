/**
 * Deliberately vulnerable Node.js server -- fixture for talon-sast eval tests.
 *
 * Each function demonstrates a realistic sink that SINK_PATTERNS in
 * code_surface.py is meant to catch.
 * THIS FILE IS TEST FIXTURE DATA -- never deploy this code.
 */

'use strict';
const child_process = require('child_process');  // vuln_class=rce (child_process sink)
const http = require('http');

// -- RCE: child_process.exec with user-supplied command ----------------------
function runCommand(userInput) {
    // UNSAFE: user input passed directly to shell
    child_process.exec('ls ' + userInput, (err, stdout) => {
        console.log(stdout);
    });
}

// -- XSS: innerHTML assignment with user-supplied data -----------------------
function displayMessage(msg) {
    // UNSAFE: setting innerHTML with unescaped user content
    document.getElementById('output').innerHTML = msg;   // vuln_class=xss
}

// -- XSS: document.write with user-supplied data -----------------------------
function writeContent(content) {
    document.write(content);                             // vuln_class=xss
}

// -- SSRF: fetch() with a variable URL ---------------------------------------
async function proxyFetch(userUrl) {
    // UNSAFE: user-supplied URL passed to fetch
    const resp = await fetch(userUrl);                   // vuln_class=ssrf
    return resp.json();
}

// -- SSRF: http.get with a variable URL --------------------------------------
function legacyProxy(userUrl) {
    // UNSAFE: user-supplied URL passed to http.get
    http.get(userUrl, (res) => {                         // vuln_class=ssrf
        console.log('status:', res.statusCode);
    });
}

module.exports = { runCommand, displayMessage, writeContent, proxyFetch, legacyProxy };
