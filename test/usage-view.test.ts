import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { test } from "node:test";

test("usage view aggregates each person's model counts across their devices", () => {
  const html = readFileSync(new URL("../public/index.html", import.meta.url), "utf8");
  const source = html.slice(html.indexOf("function usageModel()"), html.indexOf("\nfunction columns("));
  assert.ok(source.startsWith("function usageModel()"));
  const now = Date.now(), hour = Math.floor((now - 3_600_000) / 3_600_000) * 3_600_000;
  const usage = {
    rangeStart: now - 86_400_000, days: 1, since: now - 2 * 86_400_000,
    devices: [{ id: "a", ownerEmail: "one" }, { id: "b", ownerEmail: "one" }, { id: "c", ownerEmail: "two" }],
    people: [{ email: "one" }, { email: "two" }],
    hours: [["a", hour, 1, 10, 2, 6, 3], ["b", hour, 1, 20, 4, 7, 5], ["c", hour, 1, 90, 1, 0, 1]],
    models: [
      { deviceId: "a", model: "sonnet", tokens: 15, turns: 1, input: 10, output: 2, cacheRead: 6, cacheWrite: 3 },
      { deviceId: "b", model: "sonnet", tokens: 29, turns: 1, input: 20, output: 4, cacheRead: 7, cacheWrite: 5 },
      { deviceId: "c", model: "opus", tokens: 92, turns: 1, input: 90, output: 1, cacheRead: 0, cacheWrite: 1 },
    ],
    sessions: [], lastActive: [],
  };
  const result = runInNewContext(`${source}\nusageModel()`, { usage, DAY: 86_400_000, HOUR: 3_600_000, userName: (email: string) => email, dayKey: (t: number) => String(t) });
  const one = result.list.find((p: { key: string }) => p.key === "one");
  const two = result.list.find((p: { key: string }) => p.key === "two");
  assert.equal(one.tokens, 44);
  assert.equal(one.modelDetails.get("sonnet").tokens, 44);
  assert.equal(one.modelDetails.get("sonnet").cacheRead, 13);
  assert.equal(one.modelDetails.has("opus"), false);
  assert.equal(two.modelDetails.get("opus").tokens, 92);
});

test("model ranking groups versions into families and filters a person's totals", () => {
  const html = readFileSync(new URL("../public/index.html", import.meta.url), "utf8");
  const start = html.indexOf("const modelName ="), end = html.indexOf("\n}", html.indexOf("function modelTotals(")) + 2;
  const ctx = runInNewContext(`${html.slice(start, end)}\n({ modelFamily, modelMatches, modelTotals })`, {});
  assert.equal(ctx.modelFamily("claude-fable-5-2"), "Fable");
  assert.equal(ctx.modelFamily("claude-opus-4-8"), "Opus");
  assert.equal(ctx.modelFamily("claude-3-5-sonnet-20241022"), "Sonnet");
  assert.equal(ctx.modelFamily("other"), "Other");
  assert.equal(ctx.modelFamily("<synthetic>"), "Other");
  const p = {
    prevTokens: 0,
    modelDetails: new Map([
      ["claude-fable-5-2", { tokens: 100, turns: 2, output: 10, cacheRead: 5 }],
      ["claude-fable-5-1", { tokens: 50, turns: 1, output: 5, cacheRead: 1 }],
      ["claude-opus-5-5", { tokens: 900, turns: 9, output: 90, cacheRead: 9 }],
    ]),
    prevModels: new Map([["claude-fable-5-1", 30], ["claude-opus-5-5", 70]]),
  };
  const fable = ctx.modelTotals(p, "fam:Fable");
  assert.equal(fable.tokens, 150); assert.equal(fable.turns, 3); assert.equal(fable.prevTokens, 30);
  assert.equal(ctx.modelTotals(p, "id:claude-fable-5-2").tokens, 100);
  assert.equal(ctx.modelTotals(p, "id:claude-fable-5-2").prevTokens, 0);
  assert.equal(ctx.modelTotals({ ...p, prevTokens: null }, "fam:Fable").prevTokens, null);
});
