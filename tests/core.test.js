const test = require("node:test");
const assert = require("node:assert/strict");
const core = require("../core");

test("UUIDv7 format & version 7 nibble", () => {
  const id = core.makeUuidV7();
  assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
});

test("JSON to TypeScript/Pydantic/Go codegen", () => {
  const out = core.jsonToTypes('{"id": 1, "active": true, "name": "nemer"}');
  assert.ok(out.includes("id: number;"));
  assert.ok(out.includes("class GeneratedPayload(BaseModel):"));
});

test("SQL index advisor extracts columns", () => {
  const adv = core.adviseSql("SELECT * FROM orders WHERE user_id = 9 AND status = 'paid'");
  assert.deepEqual(adv.columns, ["user_id", "status"]);
});
