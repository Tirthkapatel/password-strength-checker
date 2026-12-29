/* PassGuard — UI wiring: theme, show/hide, live strength, breach check. */
(function () {
  "use strict";

  var root = document.documentElement;
  var themeToggle = document.getElementById("themeToggle");
  var input = document.getElementById("passwordInput");
  var toggleVisibility = document.getElementById("toggleVisibility");
  var emptyState = document.getElementById("emptyState");
  var results = document.getElementById("results");
  var meter = document.getElementById("strengthMeter");
  var strengthLabel = document.getElementById("strengthLabel");
  var checklist = document.getElementById("checklist");
  var entropyValue = document.getElementById("entropyValue");
  var crackTimeValue = document.getElementById("crackTimeValue");
  var breachBox = document.getElementById("breachBox");
  var warningBox = document.getElementById("warningBox");

  /* ---- Theme (dark-first, choice remembered) ---- */
  function syncThemeButton() {
    var dark = root.dataset.theme !== "light";
    themeToggle.setAttribute("aria-pressed", String(!dark));
    themeToggle.setAttribute("aria-label", dark ? "Switch to light mode" : "Switch to dark mode");
  }
  themeToggle.addEventListener("click", function () {
    root.dataset.theme = root.dataset.theme === "light" ? "dark" : "light";
    try { localStorage.setItem("passguard-theme", root.dataset.theme); } catch (e) { /* ignore */ }
    syncThemeButton();
  });
  syncThemeButton();

  /* ---- Show / hide password ---- */
  toggleVisibility.addEventListener("click", function () {
    var showing = input.type === "text";
    input.type = showing ? "password" : "text";
    toggleVisibility.setAttribute("aria-pressed", String(!showing));
    toggleVisibility.setAttribute("aria-label", showing ? "Show password" : "Hide password");
    input.focus();
  });

  /* ---- Breach result rendering (skeleton → safe / pwned / error) ---- */
  function renderSkeleton() {
    breachBox.innerHTML =
      '<div class="skeleton" role="status" aria-label="Checking breach database">' +
      '<div class="skeleton-bar"></div><div class="skeleton-bar short"></div></div>';
  }
  function renderBreach(count) {
    if (count > 0) {
      breachBox.innerHTML =
        '<div class="breach-result pwned"><strong>Found in known breaches</strong>' +
        "<p>This password has appeared " + count.toLocaleString("en-IN") +
        " times in data breaches. Do not use it anywhere — pick a different one.</p></div>";
    } else {
      breachBox.innerHTML =
        '<div class="breach-result safe"><strong>Not found in known breaches</strong>' +
        "<p>Good news: this exact password does not appear in the Have I Been Pwned database.</p></div>";
    }
  }
  function renderBreachError() {
    breachBox.innerHTML =
      '<div class="breach-result error"><strong>Could not check breaches right now</strong>' +
      "<p>The breach service did not respond. Your strength result above is still valid — try again in a moment.</p></div>";
  }

  /* Debounced breach check; a token guards against out-of-order replies
     when the user keeps typing. */
  var breachTimer = null;
  var breachToken = 0;
  function scheduleBreachCheck(password) {
    clearTimeout(breachTimer);
    var token = ++breachToken;
    renderSkeleton();
    breachTimer = setTimeout(function () {
      window.PassGuardBreach.checkBreach(password)
        .then(function (count) { if (token === breachToken) renderBreach(count); })
        .catch(function () { if (token === breachToken) renderBreachError(); });
    }, 600);
  }

  /* ---- Live strength + checklist ---- */
  var TICK = '<span class="tick" aria-hidden="true"><svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="m4 12.5 5 5L20 6.5"/></svg></span>';

  function render() {
    var password = input.value;
    if (!password) {
      emptyState.hidden = false;
      results.hidden = true;
      breachToken++; // cancel any in-flight breach reply
      clearTimeout(breachTimer);
      return;
    }
    emptyState.hidden = true;
    results.hidden = false;

    var result = window.PassGuardStrength.evaluate(password);
    meter.dataset.level = String(Math.max(result.score, 1));
    meter.setAttribute("aria-valuenow", String(result.score));
    meter.setAttribute("aria-valuetext", result.label);
    strengthLabel.textContent = result.label;
    strengthLabel.dataset.level = String(result.score);
    entropyValue.textContent = String(result.entropyBits);
    crackTimeValue.textContent = result.crackTime;
    checklist.innerHTML = result.checks.map(function (check) {
      return '<li class="' + (check.ok ? "ok" : "") + '">' + TICK +
        "<span>" + check.label +
        '<span class="sr-only"> — ' + (check.ok ? "done" : "not yet") + "</span></span></li>";
    }).join("");

    warningBox.innerHTML = result.warnings.map(function (w) {
      return '<div class="warning-result"><strong>Predictable pattern</strong><p>' +
        w.message + "</p></div>";
    }).join("");

    scheduleBreachCheck(password);
  }

  input.addEventListener("input", render);

  /* ---- Generator ---- */
  var genOut = document.getElementById("generatedPassword");
  var genLength = document.getElementById("genLength");
  var genLengthValue = document.getElementById("genLengthValue");
  var genError = document.getElementById("genError");
  var copyStatus = document.getElementById("copyStatus");
  var genBoxes = {
    lower: document.getElementById("genLower"),
    upper: document.getElementById("genUpper"),
    digits: document.getElementById("genDigits"),
    symbols: document.getElementById("genSymbols")
  };
  var genUnambiguous = document.getElementById("genUnambiguous");
  var copyBtn = document.getElementById("copyGenerated");
  var useBtn = document.getElementById("useGenerated");

  function regenerate() {
    genLengthValue.textContent = genLength.value;
    try {
      var result = window.PassGuardGenerator.generate({
        length: Number(genLength.value),
        lower: genBoxes.lower.checked,
        upper: genBoxes.upper.checked,
        digits: genBoxes.digits.checked,
        symbols: genBoxes.symbols.checked,
        excludeAmbiguous: genUnambiguous.checked
      });
      genOut.textContent = result.password;
      genError.hidden = true;
      copyBtn.disabled = false;
      useBtn.disabled = false;
      copyStatus.textContent = "";
    } catch (e) {
      genOut.textContent = "";
      copyBtn.disabled = true;
      useBtn.disabled = true;
      genError.textContent = e.message;
      genError.hidden = false;
    }
  }
  document.getElementById("regenerate").addEventListener("click", regenerate);
  genLength.addEventListener("input", regenerate);
  Object.keys(genBoxes).forEach(function (k) {
    genBoxes[k].addEventListener("change", regenerate);
  });
  genUnambiguous.addEventListener("change", regenerate);
  regenerate();

  document.getElementById("copyGenerated").addEventListener("click", function () {
    var text = genOut.textContent;
    if (!text) return;
    function done() { copyStatus.textContent = "Copied — paste it somewhere safe."; }
    function fallback() {
      var ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); done(); }
      catch (e) { copyStatus.textContent = "Copy failed — select the password and copy it manually."; }
      ta.remove();
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, fallback);
    } else {
      fallback();
    }
  });

  document.getElementById("useGenerated").addEventListener("click", function () {
    if (!genOut.textContent) return;
    input.value = genOut.textContent;
    render();
    var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    document.getElementById("checker").scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth" });
    input.focus();
  });
})();
