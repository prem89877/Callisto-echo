import { ACTIVE_SUGGESTION_LIMIT, EMPTY_SUGGESTION_LIMIT, suggestionTopics, topicOrder } from "../config/suggestions.ts";
import type { SuggestionTopic } from "../config/suggestions.ts";

/** The only message fields the suggestion logic reads. */
export interface SuggestionMessage {
  role: "user" | "assistant";
  content: string;
}

export interface Suggestion {
  text: string;
  topic: SuggestionTopic;
}

function normalize(text: string): string {
  return text.trim().toLowerCase().replace(/\s+/g, " ").replace(/[.!?।]+$/u, "");
}

/** Every suggestion, grouped by topic, starter first. */
function poolFor(topic: SuggestionTopic): Suggestion[] {
  const { starter, followUps } = suggestionTopics[topic];
  return [starter, ...followUps].map((text) => ({ text, topic }));
}

/** Finds the topic a sent message belongs to: an exact suggestion first, then a keyword. */
export function topicOfMessage(content: string): SuggestionTopic | null {
  const text = normalize(content);
  for (const topic of topicOrder) {
    if (poolFor(topic).some((item) => normalize(item.text) === text)) return topic;
  }
  for (const topic of topicOrder) {
    if (suggestionTopics[topic].keywords.some((keyword) => text.includes(keyword))) return topic;
  }
  return null;
}

/**
 * Picks suggestions from the conversation state alone. Deterministic: same messages, same result.
 * - Empty conversation: one starter per topic, in a fixed order.
 * - Otherwise: follow-ups for the topic of the latest user message first, then other topics.
 * - Anything the user already sent is skipped; it only returns if nothing fresh is left.
 */
export function getSuggestions(messages: readonly SuggestionMessage[]): Suggestion[] {
  const userMessages = messages.filter((message) => message.role === "user");
  const limit = userMessages.length === 0 ? EMPTY_SUGGESTION_LIMIT : ACTIVE_SUGGESTION_LIMIT;

  /** Position of the latest send of each text; a higher number means more recent. */
  const lastSent = new Map<string, number>();
  userMessages.forEach((message, index) => lastSent.set(normalize(message.content), index));

  const latestTopic = userMessages.length > 0 ? topicOfMessage(userMessages[userMessages.length - 1].content) : null;

  let candidates: Suggestion[];
  if (userMessages.length === 0) {
    candidates = topicOrder.map((topic) => poolFor(topic)[0]);
  } else {
    // Latest topic first (if known), then the other topics in a fixed rotation.
    const start = latestTopic ? topicOrder.indexOf(latestTopic) : 0;
    const topics = topicOrder.map((_, offset) => topicOrder[(start + offset) % topicOrder.length]);
    const primary = latestTopic ? poolFor(topics[0]) : [];
    const others = latestTopic ? topics.slice(1) : topics;
    // Same-topic follow-ups, then one item per other topic, then the rest of those topics.
    candidates = [
      ...primary,
      ...others.map((topic) => poolFor(topic)[0]),
      ...others.flatMap((topic) => poolFor(topic).slice(1)),
    ];
  }

  const fresh = candidates.filter((item) => !lastSent.has(normalize(item.text)));
  const result = fresh.slice(0, limit);

  if (result.length < limit) {
    // Top up with already-used ones, the least recently sent first.
    const used = candidates
      .filter((item) => lastSent.has(normalize(item.text)))
      .sort((a, b) => (lastSent.get(normalize(a.text)) ?? 0) - (lastSent.get(normalize(b.text)) ?? 0));
    result.push(...used.slice(0, limit - result.length));
  }
  return result;
}
