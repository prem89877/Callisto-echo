import { Fragment, memo, useMemo, type ReactNode } from "react";
import type { Token, Tokens } from "marked";
import { CodeBlock } from "@/components/chat/code-block";
import { decodeEntities, getSafeUrl, parseMessageContent } from "@/lib/message-content";
import { cn } from "@/lib/utils";

/**
 * Markdown headings are shifted down two levels so that a response never
 * competes with the page's own h1 and h2.
 */
const headingStyles = [
  { tag: "h3", className: "text-xl font-semibold leading-8" },
  { tag: "h4", className: "text-lg font-semibold leading-7" },
  { tag: "h5", className: "text-base font-semibold" },
  { tag: "h6", className: "text-[15px] font-semibold" },
  { tag: "h6", className: "text-sm font-semibold" },
  { tag: "h6", className: "text-sm font-semibold text-muted" },
] as const;

const alignStyles = { left: "text-left", center: "text-center", right: "text-right" } as const;

const linkStyle =
  "rounded-sm font-medium text-accent underline underline-offset-2 hover:decoration-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent";

function renderLink(key: number, href: string, title: string | null | undefined, children: ReactNode): ReactNode {
  const url = getSafeUrl(href);
  if (!url) return <Fragment key={key}>{children}</Fragment>;

  return (
    <a
      key={key}
      href={url}
      title={title ? decodeEntities(title) : undefined}
      target="_blank"
      rel="noopener noreferrer nofollow"
      className={linkStyle}
    >
      {children}
    </a>
  );
}

function renderInline(tokens: readonly Token[]): ReactNode[] {
  return tokens.map((raw, key) => {
    const token = raw as Tokens.Generic;

    switch (token.type) {
      case "strong":
        return (
          <strong key={key} className="font-semibold">
            {renderInline(token.tokens ?? [])}
          </strong>
        );
      case "em":
        return <em key={key}>{renderInline(token.tokens ?? [])}</em>;
      case "del":
        return <del key={key}>{renderInline(token.tokens ?? [])}</del>;
      case "codespan":
        return (
          <code key={key} className="rounded-md border border-border bg-surface px-1.5 py-0.5 font-mono text-[0.875em]">
            {token.text}
          </code>
        );
      case "br":
        return <br key={key} />;
      case "link":
        return renderLink(key, token.href, token.title, renderInline(token.tokens ?? []));
      case "image":
        // Remote images are never loaded automatically; they are offered as links.
        return renderLink(key, token.href, token.title, decodeEntities(token.text || "Image"));
      case "checkbox":
        return (
          <input
            key={key}
            type="checkbox"
            checked={Boolean(token.checked)}
            disabled
            aria-label={token.checked ? "Completed" : "Not completed"}
            className="mr-2 size-3.5 translate-y-0.5 accent-accent"
          />
        );
      case "escape":
        return <Fragment key={key}>{token.text}</Fragment>;
      case "html":
        // Shown literally. React escapes it, so nothing is parsed or executed.
        return <Fragment key={key}>{token.raw}</Fragment>;
      case "text":
        return (
          <Fragment key={key}>{token.tokens ? renderInline(token.tokens) : decodeEntities(token.text)}</Fragment>
        );
      default:
        return <Fragment key={key}>{token.raw}</Fragment>;
    }
  });
}

function renderTable(key: number, table: Tokens.Table): ReactNode {
  const cellClass = (index: number) => {
    const align = table.align[index];
    return cn(
      "min-w-24 max-w-80 px-3 py-2 align-top [overflow-wrap:break-word]",
      alignStyles[align ?? "left"],
    );
  };

  return (
    <div
      key={key}
      role="region"
      aria-label="Table"
      tabIndex={0}
      className="max-w-full overflow-x-auto rounded-xl border border-border focus-visible:outline-2 focus-visible:outline-accent"
    >
      <table className="w-full border-collapse text-sm leading-6">
        <thead className="bg-surface">
          <tr>
            {table.header.map((cell, index) => (
              <th key={index} scope="col" className={cn(cellClass(index), "font-semibold")}>
                {renderInline(cell.tokens)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {table.rows.map((row, rowIndex) => (
            <tr key={rowIndex} className="border-t border-border">
              {row.map((cell, index) => (
                <td key={index} className={cellClass(index)}>
                  {renderInline(cell.tokens)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function renderList(key: number, list: Tokens.List, trailing?: ReactNode): ReactNode {
  const Tag = list.ordered ? "ol" : "ul";
  const isTaskList = list.items.every((item) => item.task);

  return (
    <Tag
      key={key}
      start={list.ordered && typeof list.start === "number" ? list.start : undefined}
      className={cn(
        "space-y-1.5 marker:text-muted",
        isTaskList ? "list-none" : cn("pl-6", list.ordered ? "list-decimal" : "list-disc"),
      )}
    >
      {list.items.map((item, index) => (
        <li key={index} className="space-y-2">
          {renderBlocks(item.tokens, index === list.items.length - 1 ? trailing : undefined)}
        </li>
      ))}
    </Tag>
  );
}

/** In tight task lists the checkbox is a sibling of its label; join them so they share a line. */
function mergeTaskCheckbox(tokens: Token[]): Token[] {
  const [first, second, ...rest] = tokens;
  if (first?.type !== "checkbox" || second?.type !== "text") return tokens;
  const label = second as Tokens.Text;
  const labelTokens = label.tokens ?? [label];
  return [{ ...label, tokens: [first, ...labelTokens] }, ...rest];
}

/** `trailing` is placed at the end of the last text block (used for the generating caret). */
function renderBlocks(tokens: readonly Token[], trailing?: ReactNode): ReactNode[] {
  const visible = mergeTaskCheckbox(tokens.filter((token) => token.type !== "space" && token.type !== "def"));

  return visible.map((raw, key) => {
    const token = raw as Tokens.Generic;
    const tail = key === visible.length - 1 ? trailing : undefined;
    const withTail = (element: ReactNode) =>
      tail ? (
        <Fragment key={key}>
          {element}
          {tail}
        </Fragment>
      ) : (
        element
      );

    switch (token.type) {
      case "paragraph":
        return (
          <p key={key}>
            {renderInline(token.tokens ?? [])}
            {tail}
          </p>
        );
      case "heading": {
        const { tag: Tag, className } = headingStyles[Math.min(Math.max(token.depth, 1), 6) - 1];
        return (
          <Tag key={key} className={cn("pt-2 first:pt-0", className)}>
            {renderInline(token.tokens ?? [])}
            {tail}
          </Tag>
        );
      }
      case "list":
        return renderList(key, token as Tokens.List, tail);
      case "code":
        return withTail(<CodeBlock key={key} code={token.text} language={token.lang} />);
      case "blockquote":
        return (
          <blockquote key={key} className="space-y-3 border-l-4 border-border pl-4 text-muted">
            {renderBlocks(token.tokens ?? [], tail)}
          </blockquote>
        );
      case "table":
        return withTail(renderTable(key, token as Tokens.Table));
      case "hr":
        return withTail(<hr key={key} className="border-border" />);
      case "html":
        return (
          <p key={key} className="whitespace-pre-wrap">
            {token.raw.trim()}
            {tail}
          </p>
        );
      // Tight list items hold bare inline content rather than paragraphs.
      case "checkbox":
      case "text":
      default:
        return (
          <div key={key}>
            {renderInline([token])}
            {tail}
          </div>
        );
    }
  });
}

interface MarkdownRendererProps {
  /** Untrusted Markdown (GitHub Flavored). */
  content: string;
  trailing?: ReactNode;
  className?: string;
}

/** Memoized so finished messages are not re-rendered while another message streams. */
export const MarkdownRenderer = memo(function MarkdownRenderer({ content, trailing, className }: MarkdownRendererProps) {
  const tokens = useMemo(() => parseMessageContent(content), [content]);

  return <div className={cn("space-y-4", className)}>{renderBlocks(tokens, trailing)}</div>;
});
