import type { UserProfile } from "@/types";

/** Shown until authentication is introduced in a later phase. */
export const guestUser: UserProfile = {
  name: "Guest",
  detail: "Local workspace",
};
