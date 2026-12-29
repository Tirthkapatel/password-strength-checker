/* PassGuard unit tests — run with: node tests/run-tests.js
   Covers the pure modules (strength + generator). No dependencies. */
"use strict";

const assert = require("node:assert");
const strength = require("../js/strength.js");
const generator = require("../js/generator.js");

let passed = 0;
function test(name, fn) {
  fn();
  passed += 1;
  console.log("ok - " + name);
}

/* ---- Strength scoring ---- */
test("empty and spaces-only passwords score 0", () => {
  assert.strictEqual(strength.evaluate("").score, 0);
  assert.strictEqual(strength.evaluate("        ").score, 0);
  assert.strictEqual(strength.evaluate("        ").entropyBits, 0);
});

test("common passwords are Very weak even with symbols (leet-speak too)", () => {
  assert.strictEqual(strength.evaluate("password").score, 0);
  assert.strictEqual(strength.evaluate("P@ssw0rd!").score, 0);
});

test("predictable patterns are capped at Weak however long they are", () => {
  assert.ok(strength.evaluate("qwertyuiop123456").score <= 1);
  assert.ok(strength.evaluate("abcd1234abcd1234").score <= 1);
  assert.ok(strength.evaluate("abcabcabcabcabc").score <= 1);
});

test("one character class is never strong", () => {
  assert.ok(strength.evaluate("aaaaaaaaaaaaaaaaaaaa").score <= 1);
  assert.ok(strength.evaluate("12345678901234567890").score <= 1);
});

test("long passphrase and mixed password score Strong or better", () => {
  assert.ok(strength.evaluate("correct horse battery staple").score >= 3);
  assert.ok(strength.evaluate("Tr7!kQ9#mZ2$vL8p").score >= 3);
});

test("unicode passwords do not crash and get a sane score", () => {
  const r = strength.evaluate("pässwörd-üñïçödé-123");
  assert.ok(r.score >= 3);
  assert.ok(r.entropyBits > 0);
  assert.ok(strength.evaluate("🔐🔐🔐🔐").score <= 1);
});

test("entropy: repeated runs add almost nothing", () => {
  assert.ok(strength.entropyBitsFor("aaaaaaaa") < 12);
  assert.ok(
    strength.entropyBitsFor("aB3!xY9#") > strength.entropyBitsFor("aaaaaaaa")
  );
});

test("crack-time labels are ordered and human", () => {
  assert.strictEqual(strength.crackTimeLabelFor(0), "Instantly");
  assert.match(strength.crackTimeLabelFor(200), /universe/);
});

/* ---- Generator ---- */
test("generator honours length and includes every selected class", () => {
  const { password } = generator.generate({
    length: 20, lower: true, upper: true, digits: true, symbols: true
  });
  assert.strictEqual(password.length, 20);
  assert.match(password, /[a-z]/);
  assert.match(password, /[A-Z]/);
  assert.match(password, /[0-9]/);
  assert.match(password, /[^A-Za-z0-9]/);
});

test("generator no-look-alikes removes l, 1, O, 0", () => {
  for (let i = 0; i < 50; i++) {
    const { password } = generator.generate({
      length: 32, lower: true, upper: true, digits: true, symbols: false,
      excludeAmbiguous: true
    });
    assert.doesNotMatch(password, /[l1O0]/);
  }
});

test("generator digits-only and empty-selection error", () => {
  const { password } = generator.generate({ length: 12, digits: true });
  assert.match(password, /^[0-9]{12}$/);
  assert.throws(
    () => generator.generate({ length: 16 }),
    /at least one character type/
  );
});

test("generated passwords pass the checker", () => {
  for (let i = 0; i < 20; i++) {
    const { password } = generator.generate({
      length: 16, lower: true, upper: true, digits: true, symbols: true
    });
    assert.ok(strength.evaluate(password).score >= 3, password);
  }
});

console.log("\n" + passed + " tests passed.");
