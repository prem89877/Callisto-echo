import type { ChatMessage } from "@/types";

/** Static sample used to preview response formatting. NOT a real AI response. */
const markdownSample = `# Response formatting preview

Yeh ek **static demo response** hai. Isme *italic*, ***bold italic***, ~~strikethrough~~ aur \`inline code\` dikh rahe hain.
Single line break bhi preserve hota hai.

## Lists

1. Pehla step
2. Doosra step
   - Nested point
   - Ek aur nested point
3. Teesra step

- [x] Completed task
- [ ] Pending task

### Links

[Example website](https://example.com), bare link https://example.com/a/very/long/path/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa aur [email link](mailto:hello@example.com).

#### Table

| Item | Description | Status | Amount |
| :--- | :--- | :---: | ---: |
| Sample A | Yeh ek lamba description hai jo wrapping check karta hai | Done | 100 |
| Sample B | \`value \\| other\` | Pending | 2,500 |

## Code

\`\`\`ts
// Long lines should scroll inside the block, not stretch the page.
export function formatAmount(value: number, currency: string = "INR", locale: string = "en-IN"): string {
  return new Intl.NumberFormat(locale, { style: "currency", currency }).format(value);
}
\`\`\`

\`\`\`
Plain block without a language
\`\`\`

> **Note:** Yeh sirf UI preview hai.
>
> Koi asli data nahi hai.

---

## Safety check

Neeche ka HTML sirf text ki tarah dikhna chahiye:

<img src="x" onerror="alert('xss')">

Unsafe link bhi clickable nahi hona chahiye: [unsafe link](javascript:alert(1)).`;

export const markdownDemoMessages: readonly ChatMessage[] = [
  {
    id: "demo-markdown-user",
    role: "user",
    content: "Markdown formatting ka preview dikhao.",
    createdAt: "2026-11-30T10:15:00",
  },
  {
    id: "demo-markdown-assistant",
    role: "assistant",
    content: markdownSample,
    createdAt: "2026-11-30T10:15:00",
  },
];
