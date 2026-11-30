import type { HTMLAttributes } from "react";
import { cn } from "@/lib/utils";

const sizes = {
  md: "max-w-3xl",
  lg: "max-w-5xl",
} as const;

interface ContainerProps extends HTMLAttributes<HTMLDivElement> {
  size?: keyof typeof sizes;
}

export function Container({ size = "lg", className, ...props }: ContainerProps) {
  return <div className={cn("mx-auto w-full px-4 sm:px-6", sizes[size], className)} {...props} />;
}
