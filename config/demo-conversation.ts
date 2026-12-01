import { markdownDemoMessages } from "@/config/demo-markdown";
import type { ChatMessage } from "@/types";

/**
 * Static demo content for previewing the conversation UI.
 * These are NOT real AI responses and nothing here fetches real data.
 */
export type DemoScenario = "conversation" | "markdown" | "thinking" | "generating" | "streaming" | "stopped" | "error" | "long" | "empty" | "disabled";

const firstQuestion: ChatMessage = {
  id: "demo-user-1",
  role: "user",
  content: "Mujhe apna electricity bill check karna hai.",
  createdAt: "2026-11-30T09:41:00",
};

const firstAnswer: ChatMessage = {
  id: "demo-assistant-1",
  role: "assistant",
  content:
    "Bilkul. Main aapka electricity bill check karne mein madad kar sakta hoon. Iske liye aapka electricity provider aur consumer number chahiye hoga.",
  createdAt: "2026-11-30T09:41:00",
};

const baseScenarios: Record<Exclude<DemoScenario, "disabled">, readonly ChatMessage[]> = {
  conversation: [
    firstQuestion,
    firstAnswer,
    {
      id: "demo-user-2",
      role: "user",
      content: "Provider: Demo Power Ltd\nConsumer number: 0000 0000 0000\nIs mahine ka due amount bata do.",
      createdAt: "2026-11-30T09:42:00",
    },
    {
      id: "demo-assistant-2",
      role: "assistant",
      content:
        "Dhanyavaad. Yeh ek demo conversation hai, isliye main asli bill fetch nahi kar raha.\n\nAsli flow mein yahan aapke bill ka summary dikhega: provider, billing period, due amount aur last date. Is phase mein sirf conversation UI ka preview hai.",
      createdAt: "2026-11-30T09:42:00",
    },
  ],
  markdown: markdownDemoMessages,
  thinking: [firstQuestion, { id: "demo-thinking", role: "assistant", content: "", createdAt: "2026-11-30T09:41:00", status: "thinking" }],
  generating: [firstQuestion, { id: "demo-generating", role: "assistant", content: "", createdAt: "2026-11-30T09:41:00", status: "generating" }],
  streaming: [
    firstQuestion,
    {
      id: "demo-streaming",
      role: "assistant",
      content:
        "Bilkul. Main aapka electricity bill check karne mein madad kar sakta hoon. Iske liye aapka **electricity provider** aur",
      createdAt: "2026-11-30T09:41:00",
      status: "streaming",
    },
  ],
  stopped: [
    firstQuestion,
    {
      id: "demo-stopped",
      role: "assistant",
      content: "Bilkul. Main aapka electricity bill check karne mein madad kar sakta hoon. Iske liye aapka **electricity provider** aur",
      createdAt: "2026-11-30T09:41:00",
      status: "stopped",
    },
  ],
  error: [
    firstQuestion,
    {
      id: "demo-error",
      role: "assistant",
      content: "",
      createdAt: "2026-11-30T09:41:00",
      status: "error",
      error: "The response could not be generated. This is a demo of the error state.",
    },
  ],
  long: [
    {
      id: "demo-long-user",
      role: "user",
      content:
        "Pichle teen mahine se mere ghar ka electricity bill kaafi zyada aa raha hai, jabki hum usage badha nahi rahe. Mujhe samajhna hai ki isme kya galat ho sakta hai aur kya mujhe provider ko complain karni chahiye.\n\nYeh meri bill ki link hai: https://example.com/bills/details?consumer=000000000000&month=2026-11&reference=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      createdAt: "2026-11-30T10:05:00",
    },
    {
      id: "demo-long-assistant",
      role: "assistant",
      content:
        "Yeh ek demo response hai, lekin asli jawab kuch is tarah ke structure mein dikh sakta hai: pehle samasya ka short summary, phir possible reasons, aur end mein agle steps.\n\nBill zyada aane ke aam kaaran: meter reading mein galti, fixed charges ya tariff slab mein badlav, purane arrears ka judna, ya ghar ke kisi appliance ka zyada power khinchna. Har kaaran ko alag se check karna padta hai.\n\nAgar aapko lagta hai ki reading galat hai, to provider ke paas meter reading ki dispute request daali ja sakti hai.\nIsme aam taur par pichle bills, meter ki photo aur consumer number chahiye hota hai.\n\nYeh sirf UI preview hai, isliye is response mein koi asli analysis ya bill data nahi hai.",
      createdAt: "2026-11-30T10:05:00",
    },
  ],
  empty: [],
};

/** "disabled" shows the normal conversation with the input turned off. */
export const demoScenarios: Record<DemoScenario, readonly ChatMessage[]> = {
  ...baseScenarios,
  disabled: baseScenarios.conversation,
};
