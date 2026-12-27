import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeDiff, DiffSpecError } from '../src/analyzer.mjs';
import worker from '../src/worker.mjs';

const CLEAN_DIFF = `diff --git a/src/math.mjs b/src/math.mjs
index 1111111..2222222 100644
--- a/src/math.mjs
+++ b/src/math.mjs
@@ -1,3 +1,6 @@
 export function add(a, b) {
   return a + b;
 }
+export function multiply(a, b) {
+  return a * b;
+}
`;

const RISKY_DIFF = `diff --git a/src/auth.mjs b/src/auth.mjs
index 1111111..2222222 100644
--- a/src/auth.mjs
+++ b/src/auth.mjs
@@ -1,4 +1,7 @@
-export function verifyToken(token) {
-  return Boolean(token);
-}
+const API_KEY = "sk-" + "1234567890abcdef1234567890";
+export function runUserCode(input) {
+  try {
+    return eval(input);
+  } catch (e) {}
+}
`;

test('analyzeDiff: clean refactor has low risk and extracts added contract', () => {
  const res = analyzeDiff(CLEAN_DIFF);
  assert.equal(res.risk_level, 'low');
  assert.ok(res.risk_score < 15);
  assert.equal(res.stats.files_changed, 1);
  assert.equal(res.stats.insertions, 3);
  assert.equal(res.hotspots.length, 0);
  assert.equal(res.contracts.length, 1);
  assert.equal(res.contracts[0].symbol, 'multiply');
  assert.equal(res.contracts[0].change_type, 'added_or_modified');
});

test('analyzeDiff: detects security hotspots, empty catch, and removed contract', () => {
  const res = analyzeDiff(RISKY_DIFF);
  assert.ok(res.risk_score >= 70, `expected >= 70, got ${res.risk_score}`);
  assert.equal(res.risk_level, 'critical');
  assert.ok(res.hotspots.some((h) => h.category === 'security'));
  assert.ok(res.hotspots.some((h) => h.category === 'error_handling'));
  assert.ok(res.hotspots.some((h) => h.category === 'breaking_api'));
  assert.ok(res.contracts.some((c) => c.symbol === 'verifyToken' && c.change_type === 'removed'));
  assert.ok(res.contracts.some((c) => c.symbol === 'runUserCode' && c.change_type === 'added_or_modified'));
});

test('analyzeDiff: enforces input type, non-empty, and size bounds', () => {
  assert.throws(() => analyzeDiff(null), (e) => e instanceof DiffSpecError && e.status === 400);
  assert.throws(() => analyzeDiff('   '), (e) => e instanceof DiffSpecError && e.status === 400);
  const huge = '+a\n'.repeat(200000);
  assert.throws(() => analyzeDiff(huge), (e) => e instanceof DiffSpecError && e.status === 413);
});

test('worker: /health, /openapi.json, OPTIONS, and POST /v1/analyze', async () => {
  const healthRes = await worker.fetch(new Request('https://example.com/health'));
  assert.equal(healthRes.status, 200);
  const healthJson = await healthRes.json();
  assert.equal(healthJson.status, 'ok');

  const specRes = await worker.fetch(new Request('https://example.com/openapi.json'));
  assert.equal(specRes.status, 200);
  const specJson = await specRes.json();
  assert.equal(specJson.openapi, '3.1.0');

  const optRes = await worker.fetch(new Request('https://example.com/v1/analyze', { method: 'OPTIONS' }));
  assert.equal(optRes.status, 204);
  assert.equal(optRes.headers.get('Access-Control-Allow-Origin'), '*');

  const analyzeRes = await worker.fetch(
    new Request('https://example.com/v1/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ diff: CLEAN_DIFF })
    })
  );
  assert.equal(analyzeRes.status, 200);
  const analyzeJson = await analyzeRes.json();
  assert.equal(analyzeJson.risk_level, 'low');
});
