/* PassGuard — local password strength evaluation.
   Pure functions, no DOM, no network: the password never leaves the page
   for this part. Exposed as window.PassGuardStrength in the browser and
   module.exports under Node so the same code can be unit-tested. */
(function (global) {
  "use strict";

  var LABELS = ["Very weak", "Weak", "Fair", "Strong", "Excellent"];

  function checksFor(password) {
    return [
      { id: "length", label: "At least 12 characters", ok: password.length >= 12 },
      { id: "lower", label: "Lowercase letters", ok: /[a-z]/.test(password) },
      { id: "upper", label: "Uppercase letters", ok: /[A-Z]/.test(password) },
      { id: "digit", label: "Numbers", ok: /[0-9]/.test(password) },
      { id: "symbol", label: "Symbols (e.g. ! @ # $)", ok: /[^A-Za-z0-9]/.test(password) },
      { id: "variety", label: "No repeated character runs", ok: !/(.)\1\1/.test(password) }
    ];
  }

  /* Score 0–4 for the meter. Length carries the most weight: a long
     passphrase beats a short, symbol-heavy password. */
  function scoreFor(password, checks) {
    if (!password || !password.trim()) return 0; // spaces only is not a password
    var classes = checks.filter(function (c) {
      return c.ok && ["lower", "upper", "digit", "symbol"].indexOf(c.id) !== -1;
    }).length;
    var score = 0;
    if (password.length >= 8) score += 1;
    if (password.length >= 12) score += 1;
    if (password.length >= 16) score += 1;
    if (classes >= 3) score += 1;
    if (password.length < 8) score = Math.min(score, 1);
    // One character class only (e.g. "aaaaaaaaaaaaaaaa") is never strong,
    // however long it is.
    if (classes <= 1) score = Math.min(score, 1);
    return Math.min(score, 4);
  }

  /* Character-pool size: how many different characters an attacker must
     try at each position, based on the classes actually present. */
  function poolSizeFor(password) {
    var pool = 0;
    if (/[a-z]/.test(password)) pool += 26;
    if (/[A-Z]/.test(password)) pool += 26;
    if (/[0-9]/.test(password)) pool += 10;
    if (/ /.test(password)) pool += 1;
    if (/[^A-Za-z0-9 ]/.test(password)) pool += 33;
    return pool;
  }

  /* Entropy estimate in bits: length x log2(pool). Repeated runs add
     almost no real entropy, so characters beyond the second in a run
     of identical characters do not count at all. This is an estimate, not a guarantee —
     a breached or predictable password is weak whatever this says. */
  function entropyBitsFor(password) {
    if (!password) return 0;
    var pool = poolSizeFor(password);
    if (pool <= 1) return 0;
    var effectiveLength = password.length;
    var runs = password.match(/(.)\1\1+/g) || [];
    runs.forEach(function (run) { effectiveLength -= run.length - 2; });
    return Math.round(effectiveLength * Math.log2(pool) * 10) / 10;
  }

  /* Average time to guess, assuming an offline attack at 10 billion
     guesses per second (a fast hash on modern hardware). An attacker
     finds the password after half the search space on average. */
  var GUESSES_PER_SECOND = 1e10;
  function crackTimeLabelFor(bits) {
    if (bits <= 0) return "Instantly";
    var seconds = Math.pow(2, bits - 1) / GUESSES_PER_SECOND;
    if (seconds < 1) return "Instantly";
    var units = [
      ["year", 365.25 * 24 * 3600],
      ["day", 24 * 3600],
      ["hour", 3600],
      ["minute", 60],
      ["second", 1]
    ];
    if (seconds >= units[0][1] * 1.38e10) return "Longer than the age of the universe";
    for (var i = 0; i < units.length; i++) {
      var value = seconds / units[i][1];
      if (value >= 1) {
        var rounded = value >= 100 ? Math.round(value).toLocaleString("en-IN")
          : Math.round(value * 10) / 10;
        return "About " + rounded + " " + units[i][0] + (rounded !== 1 && rounded !== "1" ? "s" : "");
      }
    }
    return "Instantly";
  }

  /* ---- Predictable-pattern detection (Day 3) ----
     Attackers try these first, so a password that matches one is weak
     whatever its length or symbol count says. */
  var COMMON = ("password 123456 123456789 12345 12345678 qwerty 1234567 111111 " +
    "1234567890 123123 abc123 1234 password1 iloveyou 1q2w3e4r 000000 qwerty123 " +
    "zaq12wsx dragon sunshine princess letmein 654321 monkey 27653 1qaz2wsx " +
    "123321 qwertyuiop superman asdfghjkl master hello freedom whatever qazwsx " +
    "trustno1 starwars football shadow michael chelsea password123 admin welcome " +
    "login passw0rd p@ssw0rd india cricket sachin rahul rohit virat").split(" ");

  function normalizeLeet(text) {
    var map = { "@": "a", "4": "a", "0": "o", "1": "i", "!": "i", "3": "e", "$": "s", "5": "s", "7": "t" };
    return text.toLowerCase().replace(/[@401!3$57]/g, function (ch) { return map[ch]; });
  }

  var KEYBOARD_ROWS = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"];
  function hasKeyboardRun(lower) {
    return KEYBOARD_ROWS.some(function (row) {
      var reversed = row.split("").reverse().join("");
      for (var i = 0; i + 4 <= lower.length; i++) {
        var chunk = lower.slice(i, i + 4);
        if (row.indexOf(chunk) !== -1 || reversed.indexOf(chunk) !== -1) return true;
      }
      return false;
    });
  }

  function hasSequence(lower) {
    var run = 1;
    for (var i = 1; i < lower.length; i++) {
      var diff = lower.charCodeAt(i) - lower.charCodeAt(i - 1);
      run = (diff === 1 || diff === -1) ? run + 1 : 1;
      if (run >= 4) return true;
    }
    return false;
  }

  /* Returns [{id, message}] — empty when nothing predictable is found. */
  function warningsFor(password) {
    if (!password) return [];
    var lower = password.toLowerCase();
    var stripped = normalizeLeet(password.replace(/[^A-Za-z0-9@$]+$/, "")).replace(/[^a-z]/g, "");
    var warnings = [];
    if (COMMON.indexOf(lower) !== -1 || COMMON.indexOf(stripped) !== -1) {
      warnings.push({ id: "common", message: "This is one of the most commonly used passwords — attackers try it first." });
    }
    if (hasKeyboardRun(lower)) {
      warnings.push({ id: "keyboard", message: "It contains a keyboard pattern (like qwerty or asdf) — very easy to guess." });
    } else if (hasSequence(lower)) {
      warnings.push({ id: "sequence", message: "It contains a simple sequence (like abcd or 4321) — very easy to guess." });
    }
    if (/^(19|20)\d{2}$/.test(password) || /(19|20)\d{2}/.test(password) && password.length <= 10) {
      warnings.push({ id: "year", message: "It looks like it contains a year — birth years are among the first guesses." });
    }
    if (/^(.{2,})\1+$/.test(password)) {
      warnings.push({ id: "repeated", message: "The same block of characters repeats — that adds almost no strength." });
    }
    return warnings;
  }

  function evaluate(password) {
    password = password || "";
    var checks = checksFor(password);
    var warnings = warningsFor(password);
    var score = scoreFor(password, checks);
    // A predictable password is never better than Weak, and a common
    // one is Very weak — length and symbols do not rescue it.
    if (warnings.some(function (w) { return w.id === "common"; })) score = 0;
    else if (warnings.length) score = Math.min(score, 1);
    var entropyBits = entropyBitsFor(password);
    return {
      score: score,
      label: LABELS[score],
      checks: checks,
      entropyBits: entropyBits,
      crackTime: crackTimeLabelFor(entropyBits),
      warnings: warnings
    };
  }

  var api = { evaluate: evaluate, LABELS: LABELS, entropyBitsFor: entropyBitsFor, crackTimeLabelFor: crackTimeLabelFor, warningsFor: warningsFor };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.PassGuardStrength = api;
})(typeof window !== "undefined" ? window : globalThis);
