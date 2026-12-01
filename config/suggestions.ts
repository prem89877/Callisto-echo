/**
 * Command suggestions for the assistant input. Plain data, easy to edit.
 * These are UI hints only: nothing here runs an action, detects intent or calls a model.
 */
export type SuggestionTopic = "orders" | "bills" | "travel" | "lists" | "bookings";

export interface SuggestionTopicConfig {
  /** Lowercase words used only to pick which follow-ups to show next. Not intent detection. */
  keywords: readonly string[];
  /** Shown first when the conversation is empty. */
  starter: string;
  /** Shown after the conversation has started. Hindi, Hinglish and English are mixed on purpose. */
  followUps: readonly string[];
}

/** The order here is the order starters appear in. */
export const suggestionTopics: Record<SuggestionTopic, SuggestionTopicConfig> = {
  orders: {
    keywords: ["return", "refund", "order", "delivery", "रिटर्न", "रिफंड", "ऑर्डर"],
    starter: "Mera return status check karo.",
    followUps: ["Meri refund kab tak aayegi?", "Track my latest order.", "मेरा ऑर्डर कब पहुँचेगा?"],
  },
  bills: {
    keywords: ["bill", "electricity", "due", "payment", "recharge", "बिल", "बिजली"],
    starter: "Kal ka electricity bill due hai kya?",
    followUps: ["Remind me to pay the water bill on Friday.", "Is mahine ke saare bills ki list dikhao.", "बिजली का बिल कब तक भरना है?"],
  },
  travel: {
    keywords: ["flight", "train", "ticket", "trip", "travel", "delhi", "फ्लाइट", "ट्रेन"],
    starter: "Mere liye Delhi ki flight search karo.",
    followUps: ["Find the cheapest train to Mumbai this weekend.", "Delhi mein 2 din ke liye hotel dikhao.", "कल सुबह की फ्लाइट देखो।"],
  },
  lists: {
    keywords: ["grocery", "list", "milk", "bread", "add", "ग्रोसरी", "लिस्ट"],
    starter: "Grocery list mein milk aur bread add karo.",
    followUps: ["Meri grocery list dikhao.", "Add eggs and rice to my grocery list.", "ग्रोसरी लिस्ट में अंडे जोड़ो।"],
  },
  bookings: {
    keywords: ["hotel", "booking", "cancel", "reservation", "बुकिंग", "होटल"],
    starter: "Meri hotel booking cancel karne ke options batao.",
    followUps: ["Booking ki date change kaise karein?", "What is the cancellation policy for my booking?", "मेरी बुकिंग की डिटेल्स दिखाओ।"],
  },
};

export const topicOrder = Object.keys(suggestionTopics) as SuggestionTopic[];

/** How many suggestions to show: more when there is nothing else on screen. */
export const EMPTY_SUGGESTION_LIMIT = 4;
export const ACTIVE_SUGGESTION_LIMIT = 3;
