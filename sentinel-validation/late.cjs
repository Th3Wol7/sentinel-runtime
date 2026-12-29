const assert = require("node:assert/strict");
const ms = require("ms");
assert.equal(ms("1s"), 1000);
assert.equal(require.cache[require.resolve("picocolors")], undefined);
setImmediate(() => {
  const colors = require("picocolors");
  assert.equal(colors.createColors(false).green("ready"), "ready");
  assert.equal(require.cache[require.resolve("is-number")], undefined);
});
