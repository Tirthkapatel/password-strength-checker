/* PassGuard — strong password generator.
   Uses crypto.getRandomValues (never Math.random) with rejection sampling
   so every character is equally likely. Pure and testable: pass a custom
   random source in tests. */
(function (global) {
  "use strict";

  var SETS = {
    lower: "abcdefghijklmnopqrstuvwxyz",
    upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    digits: "0123456789",
    symbols: "!@#$%^&*()-_=+[]{};:,.<>?"
  };
  var AMBIGUOUS = "Il1O0|`'\"";

  function secureRandomInt(max) {
    // Rejection sampling: discard values in the biased tail.
    var limit = Math.floor(0x100000000 / max) * max;
    var buf = new Uint32Array(1);
    do {
      global.crypto.getRandomValues(buf);
    } while (buf[0] >= limit);
    return buf[0] % max;
  }

  function stripAmbiguous(set) {
    return set.split("").filter(function (c) {
      return AMBIGUOUS.indexOf(c) === -1;
    }).join("");
  }

  /* options: { length, lower, upper, digits, symbols, excludeAmbiguous }
     Returns { password, poolSize } or throws on an impossible request. */
  function generate(options, randomInt) {
    var rand = randomInt || secureRandomInt;
    var length = Math.max(4, Math.min(128, options.length || 16));
    var chosen = Object.keys(SETS).filter(function (k) { return options[k]; })
      .map(function (k) {
        return options.excludeAmbiguous ? stripAmbiguous(SETS[k]) : SETS[k];
      })
      .filter(function (s) { return s.length > 0; });
    if (!chosen.length) throw new Error("Select at least one character type.");
    if (length < chosen.length) {
      throw new Error("Length is shorter than the selected character types.");
    }
    var pool = chosen.join("");
    var chars = [];
    // Guarantee at least one character from every selected set…
    chosen.forEach(function (set) { chars.push(set[rand(set.length)]); });
    // …then fill the rest from the full pool.
    while (chars.length < length) chars.push(pool[rand(pool.length)]);
    // Fisher–Yates shuffle so the guaranteed characters are not up front.
    for (var i = chars.length - 1; i > 0; i--) {
      var j = rand(i + 1);
      var tmp = chars[i]; chars[i] = chars[j]; chars[j] = tmp;
    }
    return { password: chars.join(""), poolSize: pool.length };
  }

  var api = { generate: generate, SETS: SETS };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.PassGuardGenerator = api;
})(typeof window !== "undefined" ? window : globalThis);
