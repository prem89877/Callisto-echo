import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { suggestionTopics, topicOrder } from "../config/suggestions.ts";
import { getSuggestions, topicOfMessage, type SuggestionMessage } from "../lib/suggestions.ts";

const user = (content: string): SuggestionMessage => ({ role: "user", content });
const assistant = (content = "ok"): SuggestionMessage => ({ role: "assistant", content });
const texts = (messages: SuggestionMessage[]) => getSuggestions(messages).map((item) => item.text);

describe("getSuggestions", () => {
  it("shows one starter per topic, at most four, when the conversation is empty", () => {
    const result = texts([]);
    assert.equal(result.length, 4);
    assert.deepEqual(result, topicOrder.slice(0, 4).map((topic) => suggestionTopics[topic].starter));
  });

  it("is deterministic", () => {
    const messages = [user("Mera return status check karo."), assistant()];
    assert.deepEqual(getSuggestions(messages), getSuggestions(messages));
  });

  it("shows at most three suggestions once the conversation has started", () => {
    assert.equal(texts([user("hello"), assistant()]).length, 3);
  });

  it("never repeats a suggestion that was already sent", () => {
    const sent = suggestionTopics.orders.starter;
    assert.ok(!texts([user(sent), assistant()]).includes(sent));
  });

  it("ignores case, spacing and the final full stop when checking for repeats", () => {
    const sent = "  mera   RETURN status check karo  ";
    assert.ok(!texts([user(sent), assistant()]).includes(suggestionTopics.orders.starter));
  });

  it("starts with follow-ups for the topic of the latest message", () => {
    const result = getSuggestions([user(suggestionTopics.travel.starter), assistant()]);
    assert.equal(result[0].topic, "travel");
    assert.ok(suggestionTopics.travel.followUps.includes(result[0].text));
  });

  it("uses topic keywords for typed messages", () => {
    assert.equal(topicOfMessage("Mujhe ek flight chahiye Pune ke liye"), "travel");
    assert.equal(topicOfMessage("बिजली का बिल"), "bills");
    assert.equal(topicOfMessage("kuch aur"), null);
  });

  it("falls back to starters for an unknown topic", () => {
    const result = getSuggestions([user("kuch aur"), assistant()]);
    assert.deepEqual(result.map((item) => item.text), topicOrder.slice(0, 3).map((topic) => suggestionTopics[topic].starter));
  });

  it("brings used suggestions back, least recent first, only when nothing fresh is left", () => {
    const every = topicOrder.flatMap((topic) => [suggestionTopics[topic].starter, ...suggestionTopics[topic].followUps]);
    const messages = every.flatMap((text) => [user(text), assistant()]);
    const result = texts(messages);
    assert.equal(result.length, 3);
    assert.deepEqual(result, every.slice(0, 3));
  });

  it("only counts user messages as used, not assistant text", () => {
    const sent = suggestionTopics.bills.starter;
    assert.ok(texts([user("hi"), assistant(sent)]).includes(sent));
  });
});

describe("suggestion data", () => {
  it("has unique, non-empty texts and sensible length", () => {
    const all = topicOrder.flatMap((topic) => [suggestionTopics[topic].starter, ...suggestionTopics[topic].followUps]);
    assert.equal(new Set(all).size, all.length);
    for (const text of all) assert.ok(text.trim().length > 0 && text.length <= 60, text);
  });
});
