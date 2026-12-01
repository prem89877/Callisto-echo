import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { decodeEntities, getSafeUrl, parseMessageContent } from "../lib/message-content.ts";

describe("parseMessageContent", () => {
  it("lexes the Markdown features the renderer supports", () => {
    const source = [
      "# Title",
      "",
      "**bold** and `code`",
      "",
      "- [x] done",
      "- [ ] todo",
      "",
      "| A | B |",
      "| - | - |",
      "| 1 | 2 |",
      "",
      "```ts",
      "const a = 1;",
      "```",
      "",
      "> quote",
    ].join("\n");

    const types = parseMessageContent(source)
      .map((token) => token.type)
      .filter((type) => type !== "space");

    assert.deepEqual(types, ["heading", "paragraph", "list", "table", "code", "blockquote"]);
  });

  it("keeps raw HTML as an html token (rendered as inert text)", () => {
    const tokens = parseMessageContent('<img src="x" onerror="alert(1)">');
    assert.ok(tokens.every((token) => token.type === "html" || token.type === "paragraph"));
  });

  it("returns no tokens for empty content", () => {
    assert.equal(parseMessageContent("").length, 0);
  });
});

describe("getSafeUrl", () => {
  it("allows http, https and mailto", () => {
    assert.equal(getSafeUrl("https://example.com/a"), "https://example.com/a");
    assert.equal(getSafeUrl("http://example.com/"), "http://example.com/");
    assert.equal(getSafeUrl("mailto:hello@example.com"), "mailto:hello@example.com");
  });

  it("blocks javascript:, data: and relative URLs", () => {
    assert.equal(getSafeUrl("javascript:alert(1)"), null);
    assert.equal(getSafeUrl("JaVaScRiPt:alert(1)"), null);
    assert.equal(getSafeUrl("data:text/html,<b>x</b>"), null);
    assert.equal(getSafeUrl("/relative/path"), null);
    assert.equal(getSafeUrl(""), null);
  });

  it("blocks entity-obfuscated javascript: URLs", () => {
    assert.equal(getSafeUrl("&#106;avascript:alert(1)"), null);
    assert.equal(getSafeUrl("&#x6A;avascript:alert(1)"), null);
  });
});

describe("decodeEntities", () => {
  it("decodes numeric and common named entities", () => {
    assert.equal(decodeEntities("&amp; &lt;b&gt; &#65; &#x42;"), "& <b> A B");
  });

  it("leaves unknown or invalid entities untouched", () => {
    assert.equal(decodeEntities("&unknown; &#0;"), "&unknown; &#0;");
  });
});
