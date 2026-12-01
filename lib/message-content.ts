import { marked, type Token } from "marked";

/**
 * The single seam between message text and rich response rendering.
 *
 * Only the `marked` lexer is used: it turns Markdown into tokens, and
 * `MarkdownRenderer` turns those tokens into React elements. No HTML string is
 * ever generated or injected, so raw HTML in a message stays inert text.
 */
export function parseMessageContent(content: string): Token[] {
  // `breaks` keeps single newlines visible, as plain-text messages did before.
  return marked.lexer(content, { gfm: true, breaks: true });
}

const SAFE_PROTOCOLS: readonly string[] = ["http:", "https:", "mailto:"];

/**
 * Returns a normalized URL only for allowed protocols. Everything else
 * (javascript:, data:, relative paths…) resolves to null and is not linked.
 */
export function getSafeUrl(href: string): string | null {
  try {
    const url = new URL(decodeEntities(href.trim()));
    return SAFE_PROTOCOLS.includes(url.protocol) ? url.href : null;
  } catch {
    return null;
  }
}

const NAMED_ENTITIES = new Map<string, string>([
  ["amp", "&"],
  ["lt", "<"],
  ["gt", ">"],
  ["quot", '"'],
  ["apos", "'"],
  ["nbsp", "\u00a0"],
  ["copy", "©"],
  ["reg", "®"],
  ["trade", "™"],
  ["hellip", "…"],
  ["ndash", "–"],
  ["mdash", "—"],
  ["rarr", "→"],
  ["larr", "←"],
  ["times", "×"],
]);

/** Decodes numeric and common named HTML entities. The result is only ever rendered as text. */
export function decodeEntities(text: string): string {
  return text.replace(/&(#\d+|#x[\da-f]+|[a-z]+);/gi, (match, body: string) => {
    if (body[0] !== "#") return NAMED_ENTITIES.get(body) ?? match;
    const isHex = body[1] === "x" || body[1] === "X";
    const code = Number.parseInt(body.slice(isHex ? 2 : 1), isHex ? 16 : 10);
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : match;
  });
}
