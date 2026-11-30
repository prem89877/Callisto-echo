import { User } from "lucide-react";
import type { UserProfile as UserProfileData } from "@/types";

export function UserProfile({ user }: { user: UserProfileData }) {
  return (
    <div className="flex items-center gap-2.5 px-2.5 py-1.5">
      <span className="flex size-8 shrink-0 items-center justify-center rounded-full bg-foreground/10 text-muted">
        <User className="size-4" aria-hidden />
      </span>
      <div className="min-w-0 leading-tight">
        <p className="truncate text-sm font-medium">{user.name}</p>
        <p className="truncate text-xs text-muted">{user.detail}</p>
      </div>
    </div>
  );
}
