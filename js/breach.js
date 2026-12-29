/* PassGuard — breach check via the Have I Been Pwned range API.
   k-anonymity: the password is SHA-1 hashed in the browser and only the
   first 5 hex characters of the hash are sent. The API returns every
   breached hash suffix starting with that prefix; matching happens here.
   The password and its full hash never leave the device. */
(function (global) {
  "use strict";

  var API = "https://api.pwnedpasswords.com/range/";

  function sha1Hex(text) {
    var bytes = new TextEncoder().encode(text);
    return crypto.subtle.digest("SHA-1", bytes).then(function (buffer) {
      return Array.from(new Uint8Array(buffer))
        .map(function (b) { return b.toString(16).padStart(2, "0"); })
        .join("")
        .toUpperCase();
    });
  }

  /* Resolves to the number of times the password appears in known
     breaches (0 = not found). Rejects on network/HTTP failure so the UI
     can show a friendly error instead of a false "safe". */
  function checkBreach(password) {
    return sha1Hex(password).then(function (hash) {
      var prefix = hash.slice(0, 5);
      var suffix = hash.slice(5);
      return fetch(API + prefix, { headers: { "Add-Padding": "true" } })
        .then(function (res) {
          if (!res.ok) throw new Error("Breach service returned " + res.status);
          return res.text();
        })
        .then(function (body) {
          var lines = body.split("\n");
          for (var i = 0; i < lines.length; i++) {
            var parts = lines[i].trim().split(":");
            if (parts[0] === suffix) return parseInt(parts[1], 10) || 0;
          }
          return 0;
        });
    });
  }

  var api = { checkBreach: checkBreach, sha1Hex: sha1Hex };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.PassGuardBreach = api;
})(typeof window !== "undefined" ? window : globalThis);
