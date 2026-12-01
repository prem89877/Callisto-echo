/**
 * Controlled mock responses for the simulated streaming demo.
 * These are NOT real AI responses: nothing here calls a model, a backend or an API.
 */
export type MockScript = { kind: "text"; text: string } | { kind: "error"; error: string };

const SIMULATED_NOTE = "_Simulated response · no AI model or backend was used._";

const defaultText = `## Simulated response

Yeh ek **simulated streaming response** hai. Text thoda-thoda karke aa raha hai, bilkul waise jaise asli response baad ke phases mein aayega.

### Is demo mein kya dikhta hai

1. Pehle *thinking* state
2. Phir *generating* state
3. Uske baad text *streaming*
4. Aakhir mein *completed* state

Aap beech mein **Stop** daba kar generation rok sakte hain. Jo text aa chuka hoga wo wahin rahega.

${SIMULATED_NOTE}`;

const codeText = `## Code example

Neeche ek chhota sample hai. Isse code block ka streaming behaviour dikhta hai:

\`\`\`ts
type Bill = { provider: string; amount: number };

export function totalDue(bills: Bill[]): number {
  return bills.reduce((sum, bill) => sum + bill.amount, 0);
}
\`\`\`

Yeh function sirf demo ke liye hai, \`totalDue\` kisi asli data par nahi chalta.

${SIMULATED_NOTE}`;

function buildLongText(): string {
  const sections = Array.from({ length: 14 }, (_, index) => {
    const n = index + 1;
    return `### Section ${n}

Yeh section ${n} ka **sample paragraph** hai. Lambe responses mein bhi layout stable rehna chahiye, aur scrolling bhi smooth chalni chahiye. Is paragraph ka maqsad sirf jagah gherna hai taaki lambi generation ka behaviour test ho sake.

- Pehla point, section ${n}
- Doosra point, \`inline code\` ke saath
- Teesra point`;
  });

  return `## Long simulated response

${sections.join("\n\n")}

| Check | Result |
| :--- | :--- |
| Long text | Simulated |
| Scrolling | Test karein |

${SIMULATED_NOTE}`;
}

const longText = buildLongText();

const errorMessage = "The simulated response failed. This is a UI test; no real request was made.";

/**
 * Picks a mock script from keywords in the user's message:
 * "error" fails the first attempt (a retry then succeeds), "long" and "code" pick other samples.
 */
export function pickMockScript(prompt: string, attempt: number): MockScript {
  if (/\b(error|fail|failed)\b/i.test(prompt) && attempt === 0) return { kind: "error", error: errorMessage };
  if (/\blong\b/i.test(prompt)) return { kind: "text", text: longText };
  if (/\bcode\b/i.test(prompt)) return { kind: "text", text: codeText };
  return { kind: "text", text: defaultText };
}
