import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeDiff, DiffSpecError } from '../src/analyzer.mjs';

test('analyzeDiff: handles multi-file unified diff with new file creation and deletions', () => {
  const multiDiff = `diff --git a/newfile.js b/newfile.js
new file mode 100644
--- /dev/null
+++ b/newfile.js
@@ -0,0 +1,5 @@
+export const API_KEY = "dummy";
+export async function fetchRemote() {
+  return fetch("https://api.example.com");
+}
+app.get('/users/:id', handler);
diff --git a/deleted.py b/deleted.py
deleted file mode 100644
--- a/deleted.py
+++ /dev/null
@@ -1,2 +0,0 @@
-def old_handler():
-    pass
`;

  const res = analyzeDiff(multiDiff);
  assert.equal(res.stats.files_changed, 2);
  assert.equal(res.stats.insertions, 5);
  assert.equal(res.stats.deletions, 2);
  assert.ok(res.contracts.some(c => c.symbol === 'API_KEY' && c.change_type === 'added_or_modified'));
  assert.ok(res.contracts.some(c => c.symbol === 'fetchRemote' && c.change_type === 'added_or_modified'));
  assert.ok(res.contracts.some(c => c.symbol === 'GET /users/:id' && c.change_type === 'added_or_modified'));
  assert.ok(res.contracts.some(c => c.symbol === 'old_handler' && c.change_type === 'removed'));
});

test('analyzeDiff: catches SQL string concatenation and dynamic execution patterns', () => {
  const injectionDiff = `diff --git a/src/db.mjs b/src/db.mjs
--- a/src/db.mjs
+++ b/src/db.mjs
@@ -10,3 +10,4 @@
+const query = "SELECT * FROM users WHERE id = '" + userId + "'";
+const result = child_process.execSync("whoami");
`;
  const res = analyzeDiff(injectionDiff);
  assert.ok(res.hotspots.some(h => h.category === 'security' && h.reason.includes('SQL')));
  assert.ok(res.hotspots.some(h => h.category === 'security' && h.reason.includes('Dynamic code execution')));
  assert.ok(res.risk_score >= 40);
});

test('analyzeDiff: handles diffs with no hunk headers or git headers gracefully', () => {
  const simpleDiff = `+export function standaloneHelper() { return true; }\n-export function deprecatedHelper() {}\n`;
  const res = analyzeDiff(simpleDiff);
  assert.equal(res.stats.insertions, 1);
  assert.equal(res.stats.deletions, 1);
  assert.ok(res.contracts.some(c => c.symbol === 'standaloneHelper'));
  assert.ok(res.contracts.some(c => c.symbol === 'deprecatedHelper' && c.change_type === 'removed'));
});

test('analyzeDiff: bounds risk_score strictly between 0 and 100', () => {
  // Diff that triggers multiple severe rules
  const criticalDiff = `diff --git a/src/dangerous.js b/src/dangerous.js
--- a/src/dangerous.js
+++ b/src/dangerous.js
@@ -1,5 +1,10 @@
+const key = "sk-" + "a".repeat(25);
+eval(input);
+Function("return 1")();
+const x = { rejectUnauthorized: false };
+Access-Control-Allow-Origin: *
`;
  const res = analyzeDiff(criticalDiff);
  assert.ok(res.risk_score <= 100, 'Score cannot exceed 100');
  assert.ok(res.risk_score >= 70, 'Critical diff must be >= 70');
  assert.equal(res.risk_level, 'critical');
});
