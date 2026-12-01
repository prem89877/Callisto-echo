/** True for macOS and iOS/iPadOS, where the shortcut modifier is Cmd instead of Ctrl. */
export function isApplePlatform(platform: string | undefined, userAgent?: string): boolean {
  if (platform) return /mac|iphone|ipad|ipod/i.test(platform);
  return /Macintosh|iPhone|iPad|iPod/i.test(userAgent ?? "");
}
