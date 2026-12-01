/**
 * Quick actions: one-tap shortcuts that send a ready-made command into the normal chat.
 * Plain data, no icons (the component maps ids to icons). These do not run anything by themselves.
 */
export type QuickActionId =
  | "track-return"
  | "check-refund"
  | "explore-cancellation"
  | "search-flights"
  | "search-hotels"
  | "search-trains"
  | "add-grocery"
  | "check-bills"
  | "bill-reminder"
  | "track-complaint";

export interface QuickAction {
  id: QuickActionId;
  /** Short button text. */
  label: string;
  /** The exact text sent as the user's message. */
  command: string;
  /** Shown straight away; the rest sit behind "More". */
  primary: boolean;
}

/** Array order is display order. */
export const quickActions: readonly QuickAction[] = [
  { id: "track-return", label: "Track Return", command: "Mera return status check karo.", primary: true },
  { id: "search-flights", label: "Search Flights", command: "Mere liye flights search karo.", primary: true },
  { id: "add-grocery", label: "Add Grocery Items", command: "Meri grocery list mein items add karo.", primary: true },
  { id: "check-bills", label: "Check Bills", command: "Mere pending bills check karo.", primary: true },
  { id: "check-refund", label: "Check Refund", command: "Meri refund ka status check karo.", primary: true },
  { id: "search-hotels", label: "Search Hotels", command: "Mere liye hotels search karo.", primary: true },
  { id: "explore-cancellation", label: "Explore Cancellation", command: "Mere order ya booking ko cancel karne ke options batao.", primary: false },
  { id: "search-trains", label: "Search Trains", command: "Mere liye trains search karo.", primary: false },
  { id: "bill-reminder", label: "Create Bill Reminder", command: "Mere bill ka reminder bana do.", primary: false },
  { id: "track-complaint", label: "Track Complaint", command: "Meri complaint ka status track karo.", primary: false },
];
