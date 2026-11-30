import { Sparkles } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Container } from "@/components/layout/container";
import { siteConfig } from "@/config/site";

export default function HomePage() {
  return (
    <main className="relative flex min-h-screen items-center overflow-hidden">
      <div
        aria-hidden
        className="pointer-events-none absolute left-1/2 top-1/3 h-96 w-96 -translate-x-1/2 -translate-y-1/2 rounded-full bg-violet-600/20 blur-3xl"
      />
      <Container className="relative flex flex-col items-center text-center">
        <Badge>
          <Sparkles className="size-3.5" aria-hidden />
          Coming soon
        </Badge>
        <h1 className="mt-6 text-5xl font-semibold tracking-[0.2em] sm:text-7xl">
          {siteConfig.name}
        </h1>
        <p className="mt-6 max-w-md text-base text-zinc-400 sm:text-lg">{siteConfig.tagline}</p>
      </Container>
    </main>
  );
}
