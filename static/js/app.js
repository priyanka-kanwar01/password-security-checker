/*
 * Password Security Analyzer - browser logic.
 *
 * Privacy rules followed in this file:
 *  - The password lives only in the <input> element and in short-lived local
 *    variables. It is never written to localStorage, sessionStorage, cookies,
 *    URLs, the console, or the DOM (other than the password input itself).
 *  - All DOM output uses textContent / createElement. Never innerHTML.
 *  - Strength analysis and SHA-256 never touch the network.
 *  - The breach check sends only the first 5 characters of the SHA-1 hash.
 *
 * The pure functions are also exported for Node so the Python test suite can
 * test the real code (see tests/test_app.py).
 */
(function (root) {
  "use strict";

  // ======================================================================
  // Strength analysis (pure functions, no DOM, no network)
  // ======================================================================

  // Short list of very common password patterns. It exists only to flag obvious
  // choices; the breach check is the real defence against common passwords.
  var COMMON_PASSWORDS = [
    "password", "123456", "123456789", "12345678", "12345", "1234567",
    "1234567890", "qwerty", "qwertyuiop", "abc123", "111111", "123123",
    "admin", "letmein", "welcome", "monkey", "dragon", "football",
    "iloveyou", "login", "princess", "sunshine", "master", "hello",
    "freedom", "whatever", "trustno1", "starwars", "shadow", "superman",
    "baseball", "batman", "access", "qazwsx", "1q2w3e4r", "000000",
    "654321", "666666", "121212", "123321", "changeme", "secret",
    "summer", "flower", "cheese", "passw0rd", "zaq12wsx", "admin123",
    "welcome1", "p@ssword", "qwerty123", "letmein1", "default", "guest"
  ];
  var COMMON_SET = {};
  COMMON_PASSWORDS.forEach(function (p) { COMMON_SET[p] = true; });

  var KEYBOARD_ROWS = [
    "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
    "qazwsxedcrfv", "1qaz2wsx3edc", "!@#$%^&*()"
  ];

  var LEET = { "@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t" };

  var KEYBOARD_WINDOWS = (function () {
    var set = {};
    KEYBOARD_ROWS.forEach(function (row) {
      [row, row.split("").reverse().join("")].forEach(function (r) {
        for (var i = 0; i + 4 <= r.length; i++) { set[r.substr(i, 4)] = true; }
      });
    });
    return set;
  })();

  var MAX_SCORE = 6;
  // Estimated-entropy thresholds (bits) that raise the score from 0 to 6.
  var SCORE_THRESHOLDS = [20, 36, 48, 60, 72, 84];

  function isAlnum(ch) { return /^[a-z0-9]$/i.test(ch); }

  /** Mark characters belonging to a run of the same character (3 or more). */
  function markRepeats(chars, covered) {
    var found = false;
    var i = 0;
    while (i < chars.length) {
      var j = i;
      while (j + 1 < chars.length && chars[j + 1] === chars[i]) { j++; }
      if (j - i + 1 >= 3) {
        found = true;
        for (var k = i + 1; k <= j; k++) { covered[k] = true; }
      }
      i = j + 1;
    }
    // A short block repeated end to end, e.g. "abab" or "xyzxyz".
    var n = chars.length;
    for (var p = 1; p <= n / 2; p++) {
      if (n % p !== 0) { continue; }
      var block = chars.slice(0, p).join("");
      if (block.repeat(n / p) === chars.join("")) {
        found = true;
        for (var m = p; m < n; m++) { covered[m] = true; }
        break;
      }
    }
    return found;
  }

  /** Mark ascending or descending runs of 3+ letters/digits, e.g. "abc", "987". */
  function markSequences(chars, covered) {
    var found = false;
    var lower = chars.map(function (c) { return c.toLowerCase(); });
    var i = 0;
    while (i < lower.length - 1) {
      var step = lower[i + 1].charCodeAt(0) - lower[i].charCodeAt(0);
      if ((step === 1 || step === -1) && isAlnum(lower[i]) && isAlnum(lower[i + 1])) {
        var j = i + 1;
        while (
          j + 1 < lower.length &&
          isAlnum(lower[j + 1]) &&
          lower[j + 1].charCodeAt(0) - lower[j].charCodeAt(0) === step
        ) { j++; }
        if (j - i + 1 >= 3) {
          found = true;
          for (var k = i + 1; k <= j; k++) { covered[k] = true; }
        }
        i = j;
      } else {
        i++;
      }
    }
    return found;
  }

  /** Mark 4+ character runs that follow a keyboard row, e.g. "qwer", "asdf". */
  function markKeyboard(chars, covered) {
    var found = false;
    var lower = chars.join("").toLowerCase();
    for (var i = 0; i + 4 <= lower.length; i++) {
      if (KEYBOARD_WINDOWS[lower.substr(i, 4)]) {
        found = true;
        for (var k = i + 1; k < i + 4; k++) { covered[k] = true; }
      }
    }
    return found;
  }

  function stripTrailing(s) { return s.replace(/[0-9!@#$%^&*._-]+$/, ""); }

  function leetNormalize(s) {
    return s.split("").map(function (c) { return LEET[c] || c; }).join("");
  }

  /** True if the password is, or is a lightly decorated version of, a common one. */
  function isCommonPassword(password) {
    var lower = password.toLowerCase();
    var candidates = [lower, stripTrailing(lower), leetNormalize(lower), stripTrailing(leetNormalize(lower))];
    for (var i = 0; i < candidates.length; i++) {
      var c = candidates[i];
      if (c && Object.prototype.hasOwnProperty.call(COMMON_SET, c)) { return true; }
    }
    return false;
  }

  function poolSize(chars) {
    var lower = false, upper = false, digit = false, symbol = false, other = false;
    chars.forEach(function (c) {
      if (/[a-z]/.test(c)) { lower = true; }
      else if (/[A-Z]/.test(c)) { upper = true; }
      else if (/[0-9]/.test(c)) { digit = true; }
      else if (c.charCodeAt(0) < 128) { symbol = true; }
      else { other = true; }
    });
    return (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (symbol ? 33 : 0) + (other ? 64 : 0);
  }

  function labelFor(score) {
    if (score <= 1) { return "Weak"; }
    if (score <= 3) { return "Medium"; }
    if (score <= 5) { return "Strong"; }
    return "Very Strong";
  }

  /**
   * Analyse a password. Returns a plain object; never stores or logs the input.
   * The score is an estimate based on length, character variety, and detected
   * patterns. It is guidance, not a guarantee.
   */
  function analyzeStrength(password) {
    var chars = Array.from(typeof password === "string" ? password : "");
    var length = chars.length;

    if (length === 0) {
      return {
        empty: true, length: 0, score: 0, maxScore: MAX_SCORE, label: "Empty",
        level: "none", bits: 0, checks: [], recommendations: []
      };
    }

    var has = {
      upper: chars.some(function (c) { return /[A-Z]/.test(c); }),
      lower: chars.some(function (c) { return /[a-z]/.test(c); }),
      digit: chars.some(function (c) { return /[0-9]/.test(c); }),
      special: chars.some(function (c) { return !/[A-Za-z0-9]/.test(c); })
    };

    var covered = {};
    var repeats = markRepeats(chars, covered);
    var sequences = markSequences(chars, covered);
    var keyboard = markKeyboard(chars, covered);
    var common = isCommonPassword(chars.join(""));

    var coveredCount = Object.keys(covered).length;
    var effectiveLength = Math.max(0, length - coveredCount);
    var pool = poolSize(chars);
    var bits = pool > 0 ? effectiveLength * Math.log2(pool) : 0;

    var score = 0;
    SCORE_THRESHOLDS.forEach(function (t) { if (bits >= t) { score++; } });
    if (length < 8) { score = Math.min(score, 1); }
    if (common) { score = Math.min(score, 1); }

    var label = labelFor(score);
    var level = label.toLowerCase().replace(" ", "-");

    var checks = [
      { id: "length", label: "12+ characters", pass: length >= 12, kind: "requirement" },
      { id: "upper", label: "Uppercase letters", pass: has.upper, kind: "requirement" },
      { id: "lower", label: "Lowercase letters", pass: has.lower, kind: "requirement" },
      { id: "digit", label: "Numbers", pass: has.digit, kind: "requirement" },
      { id: "special", label: "Special characters", pass: has.special, kind: "requirement" },
      { id: "repeats", label: "No repeated characters or blocks", pass: !repeats, kind: "pattern" },
      { id: "sequences", label: "No sequences like abc or 123", pass: !sequences, kind: "pattern" },
      { id: "keyboard", label: "No keyboard patterns like qwer", pass: !keyboard, kind: "pattern" },
      { id: "common", label: "Not a common password", pass: !common, kind: "pattern" }
    ];

    var recs = [];
    if (common) { recs.push("This matches a very common password. Choose something unique."); }
    if (length < 12) { recs.push("Use at least 12 characters. 16 or more is better."); }
    else if (length < 16) { recs.push("Use a longer passphrase with 16+ characters."); }
    if (length < 16) {
      if (!has.upper) { recs.push("Add uppercase letters."); }
      if (!has.lower) { recs.push("Add lowercase letters."); }
      if (!has.digit) { recs.push("Add numbers."); }
      if (!has.special) { recs.push("Add special characters."); }
    }
    if (repeats) { recs.push("Avoid repeated characters or repeated blocks."); }
    if (sequences) { recs.push("Avoid sequences such as abc or 123."); }
    if (keyboard) { recs.push("Avoid keyboard patterns such as qwer or asdf."); }
    if (recs.length === 0) {
      recs.push("Use a different password for every account and keep them in a password manager.");
    }

    return {
      empty: false, length: length, score: score, maxScore: MAX_SCORE, label: label,
      level: level, bits: Math.round(bits), checks: checks, recommendations: recs
    };
  }

  // ======================================================================
  // Hashing and breach-check helpers
  // ======================================================================

  function getSubtle() {
    var c = root.crypto;
    if (c && c.subtle) { return c.subtle; }
    // Node (used by the test suite) exposes Web Crypto via require("crypto").
    if (typeof require === "function") {
      return require("crypto").webcrypto.subtle;
    }
    throw new Error("Web Crypto is unavailable. Open this page over HTTPS or on localhost.");
  }

  function toHex(buffer) {
    return Array.from(new Uint8Array(buffer))
      .map(function (b) { return b.toString(16).padStart(2, "0"); })
      .join("");
  }

  function digestHex(algorithm, text) {
    var data = new TextEncoder().encode(text);
    return getSubtle().digest(algorithm, data).then(toHex);
  }

  function sha256Hex(text) { return digestHex("SHA-256", text); }
  function sha1Hex(text) { return digestHex("SHA-1", text); }

  /** Look up a hash suffix in the {SUFFIX: count} map returned by the server. */
  function findCount(matches, suffix) {
    if (!matches || typeof matches !== "object") { return 0; }
    var key = String(suffix).toUpperCase();
    if (!Object.prototype.hasOwnProperty.call(matches, key)) { return 0; }
    var n = Number(matches[key]);
    return Number.isFinite(n) && n > 0 ? n : 0;
  }

  /**
   * k-anonymity breach check. The full password and full hash stay in the
   * browser; only the 5-character prefix is sent.
   */
  function checkBreach(password) {
    return sha1Hex(password).then(function (hash) {
      var upper = hash.toUpperCase();
      var prefix = upper.slice(0, 5);
      var suffix = upper.slice(5);

      var controller = new AbortController();
      var timer = setTimeout(function () { controller.abort(); }, 15000);

      return fetch("/api/breach-check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prefix: prefix }),
        cache: "no-store",
        credentials: "same-origin",
        referrerPolicy: "no-referrer",
        signal: controller.signal
      }).then(function (res) {
        clearTimeout(timer);
        return res.json().catch(function () { return {}; }).then(function (data) {
          if (!res.ok) { throw new Error(data.error || "The breach check failed."); }
          var count = findCount(data.matches, suffix);
          return { found: count > 0, count: count };
        });
      }, function (err) {
        clearTimeout(timer);
        if (err && err.name === "AbortError") {
          throw new Error("The breach check timed out. Try again.");
        }
        throw new Error("Could not reach the server. Check your connection.");
      });
    });
  }

  function encryptPassword(password) {
    return fetch("/api/encrypt", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: password }),
      cache: "no-store",
      credentials: "same-origin",
      referrerPolicy: "no-referrer"
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) { throw new Error(data.error || "Encryption failed."); }
        if (typeof data.ciphertext !== "string") { throw new Error("Encryption failed."); }
        return data.ciphertext;
      });
    }, function () {
      throw new Error("Could not reach the server. Check your connection.");
    });
  }

  // ======================================================================
  // Node export (for tests). In the browser `module` is undefined.
  // ======================================================================
  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      analyzeStrength: analyzeStrength,
      sha256Hex: sha256Hex,
      sha1Hex: sha1Hex,
      findCount: findCount,
      isCommonPassword: isCommonPassword,
      getCommonPasswords: function () { return COMMON_PASSWORDS.slice(); }
    };
  }

  if (typeof document === "undefined") { return; }

  // ======================================================================
  // UI wiring (browser only)
  // ======================================================================
  var $ = function (id) { return document.getElementById(id); };

  var input = $("password");
  var autoClear = $("auto-clear");
  var latest = { hash: "", cipher: "" };

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text !== undefined) { node.textContent = text; }
    return node;
  }

  function replaceChildren(parent, children) {
    while (parent.firstChild) { parent.removeChild(parent.firstChild); }
    children.forEach(function (c) { parent.appendChild(c); });
  }

  function statusBox(kind, title, lines) {
    var box = el("div", "status " + kind);
    box.appendChild(el("strong", null, title));
    lines.forEach(function (line) { box.appendChild(el("p", null, line)); });
    return box;
  }

  function setBusy(button, busy, idleText, busyText) {
    button.disabled = busy;
    button.textContent = busy ? busyText : idleText;
  }

  function maybeClearAfterAction() {
    if (autoClear.checked) { clearPassword(); }
  }

  function clearPassword() {
    input.value = "";
    renderStrength();
  }

  // ---- Strength ---------------------------------------------------------
  function renderStrength() {
    var r = analyzeStrength(input.value);
    var meter = $("meter");
    var segments = meter.children;

    meter.setAttribute("data-level", r.level);
    meter.setAttribute("aria-valuenow", String(r.score));
    meter.setAttribute("aria-valuetext", r.empty ? "No password entered" : r.label);
    for (var i = 0; i < segments.length; i++) {
      segments[i].className = i < r.score ? "on" : "";
    }

    var checklist = $("checklist");
    var recs = $("recommendations");

    if (r.empty) {
      $("strength-label").textContent = "Waiting for input";
      $("strength-score").textContent = "";
      $("strength-detail").textContent = "Type a password to see live feedback. Analysis runs entirely in your browser.";
      replaceChildren(checklist, []);
      recs.hidden = true;
      return;
    }

    $("strength-label").textContent = r.label;
    $("strength-score").textContent = "Score " + r.score + "/" + r.maxScore;
    $("strength-detail").textContent =
      r.length + " characters, about " + r.bits + " bits of estimated entropy. This is an estimate, not a guarantee.";

    replaceChildren(checklist, r.checks.map(function (c) {
      var li = el("li", c.pass ? "pass" : "fail");
      li.appendChild(el("span", "mark", c.pass ? "\u2713" : "\u2717"));
      li.appendChild(el("span", null, c.label));
      return li;
    }));

    replaceChildren($("recommendation-list"), r.recommendations.map(function (t) {
      return el("li", null, t);
    }));
    recs.hidden = false;
  }

  // ---- Clipboard --------------------------------------------------------
  function copyText(text, button, idleText) {
    if (!text) { return; }
    var done = function (msg) {
      button.textContent = msg;
      setTimeout(function () { button.textContent = idleText; }, 1500);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        function () { done("Copied"); },
        function () { done("Copy failed"); }
      );
    } else {
      done("Copy unavailable");
    }
  }

  // ---- SHA-256 ----------------------------------------------------------
  $("hash-btn").addEventListener("click", function () {
    var btn = $("hash-btn");
    var out = $("hash-result");
    var pw = input.value;
    if (!pw) {
      replaceChildren(out, [statusBox("error", "Enter a password first", ["Type a password above, then generate its hash."])]);
      return;
    }
    setBusy(btn, true, "Generate hash", "Hashing...");
    sha256Hex(pw).then(function (hex) {
      latest.hash = hex;
      replaceChildren(out, [
        el("p", "muted", "SHA-256 (" + hex.length + " hexadecimal characters). One-way: it cannot be reversed into the password."),
        el("code", "code-out", hex)
      ]);
      $("hash-copy").disabled = false;
      maybeClearAfterAction();
    }).catch(function (err) {
      replaceChildren(out, [statusBox("error", "Could not create the hash", [err.message])]);
    }).then(function () {
      setBusy(btn, false, "Generate hash", "Hashing...");
    });
    pw = null;
  });

  $("hash-copy").addEventListener("click", function () {
    copyText(latest.hash, $("hash-copy"), "Copy hash");
  });

  // ---- Breach check -----------------------------------------------------
  $("breach-btn").addEventListener("click", function () {
    var btn = $("breach-btn");
    var out = $("breach-result");
    var pw = input.value;
    if (!pw) {
      replaceChildren(out, [statusBox("error", "Enter a password first", ["Type a password above, then run the check."])]);
      return;
    }
    setBusy(btn, true, "Check breaches", "Checking...");
    replaceChildren(out, [el("p", "muted", "Contacting the breach service with a 5-character hash prefix...")]);

    checkBreach(pw).then(function (res) {
      if (res.found) {
        replaceChildren(out, [statusBox("danger", "\u26A0 Password found in data breaches", [
          "This password has appeared " + res.count.toLocaleString() + " times in known breached-password datasets.",
          "Recommendation: do not use this password."
        ])]);
      } else {
        replaceChildren(out, [statusBox("ok", "\u2713 No match found", [
          "No match was found in the HIBP dataset at the time of checking.",
          "This does not guarantee the password is safe or has never been exposed."
        ])]);
      }
      maybeClearAfterAction();
    }).catch(function (err) {
      replaceChildren(out, [statusBox("error", "Breach check unavailable", [err.message])]);
    }).then(function () {
      setBusy(btn, false, "Check breaches", "Checking...");
    });
    pw = null;
  });

  // ---- Encryption -------------------------------------------------------
  $("enc-btn").addEventListener("click", function () {
    var btn = $("enc-btn");
    var out = $("enc-result");
    var pw = input.value;
    if (!pw) {
      replaceChildren(out, [statusBox("error", "Enter a password first", ["Type a password above, then encrypt it."])]);
      return;
    }
    setBusy(btn, true, "Encrypt", "Encrypting...");
    encryptPassword(pw).then(function (token) {
      latest.cipher = token;
      replaceChildren(out, [
        el("p", "muted", "Fernet ciphertext. Reversible only with the server's secret key."),
        el("code", "code-out", token)
      ]);
      $("enc-copy").disabled = false;
      $("enc-clear").disabled = false;
      clearPassword(); // always clear after sending the password to the server
    }).catch(function (err) {
      replaceChildren(out, [statusBox("error", "Encryption failed", [err.message])]);
    }).then(function () {
      setBusy(btn, false, "Encrypt", "Encrypting...");
    });
    pw = null;
  });

  $("enc-copy").addEventListener("click", function () {
    copyText(latest.cipher, $("enc-copy"), "Copy ciphertext");
  });

  $("enc-clear").addEventListener("click", function () {
    latest.cipher = "";
    replaceChildren($("enc-result"), [el("p", "muted", "No ciphertext yet.")]);
    $("enc-copy").disabled = true;
    $("enc-clear").disabled = true;
  });

  // ---- Show / hide, clear all ------------------------------------------
  $("toggle-visibility").addEventListener("click", function () {
    var btn = $("toggle-visibility");
    var show = input.type === "password";
    input.type = show ? "text" : "password";
    btn.textContent = show ? "Hide" : "Show";
    btn.setAttribute("aria-pressed", String(show));
  });

  $("clear-all").addEventListener("click", function () {
    latest.hash = "";
    latest.cipher = "";
    clearPassword();
    input.type = "password";
    $("toggle-visibility").textContent = "Show";
    $("toggle-visibility").setAttribute("aria-pressed", "false");
    replaceChildren($("hash-result"), [el("p", "muted", "No hash yet.")]);
    replaceChildren($("breach-result"), [el("p", "muted", "No check yet.")]);
    replaceChildren($("enc-result"), [el("p", "muted", "No ciphertext yet.")]);
    $("hash-copy").disabled = true;
    $("enc-copy").disabled = true;
    $("enc-clear").disabled = true;
    input.focus();
  });

  input.addEventListener("input", renderStrength);

  // Do not leave a password in a page that goes into the back/forward cache.
  window.addEventListener("pagehide", function () { input.value = ""; });

  renderStrength();
})(typeof globalThis !== "undefined" ? globalThis : this);
