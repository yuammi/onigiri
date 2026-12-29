import {
  BookOpen,
  Bot,
  Briefcase,
  Camera,
  Cloud,
  Code2,
  Cpu,
  CreditCard,
  FlaskConical,
  Gamepad2,
  Globe,
  KeyRound,
  Lock,
  Mail,
  Megaphone,
  Music,
  Rocket,
  Shield,
  ShoppingBag,
  Sparkles,
  Star,
  Store,
  Video,
  Wallet,
  type LucideIcon,
} from "lucide-react";
import {
  siAirbnb,
  siAliexpress,
  siAnthropic,
  siApple,
  siBinance,
  siBitcoin,
  siClaude,
  siCloudflare,
  siCoinbase,
  siDiscord,
  siEbay,
  siEthereum,
  siEtsy,
  siFacebook,
  siFigma,
  siGithub,
  siGitlab,
  siGmail,
  siGoogle,
  siGooglegemini,
  siHuggingface,
  siInstagram,
  siMeta,
  siNetflix,
  siNotion,
  siPaypal,
  siPinterest,
  siProtonmail,
  siReddit,
  siShopee,
  siShopify,
  siSnapchat,
  siSpotify,
  siSteam,
  siStripe,
  siTelegram,
  siThreads,
  siTiktok,
  siTwitch,
  siVercel,
  siWhatsapp,
  siWise,
  siX,
  siYoutube,
} from "simple-icons";

// Microsoft Fluent UI Emoji 3D subset (MIT License — see src/assets/fluent-emoji/LICENSE.txt)
import emojiBriefcase from "@/assets/fluent-emoji/briefcase.png";
import emojiBullseye from "@/assets/fluent-emoji/bullseye.png";
import emojiButterfly from "@/assets/fluent-emoji/butterfly.png";
import emojiCatFace from "@/assets/fluent-emoji/cat_face.png";
import emojiCherryBlossom from "@/assets/fluent-emoji/cherry_blossom.png";
import emojiCreditCard from "@/assets/fluent-emoji/credit_card.png";
import emojiFire from "@/assets/fluent-emoji/fire.png";
import emojiClover from "@/assets/fluent-emoji/four_leaf_clover.png";
import emojiFox from "@/assets/fluent-emoji/fox.png";
import emojiGem from "@/assets/fluent-emoji/gem_stone.png";
import emojiGlobe from "@/assets/fluent-emoji/globe.png";
import emojiHerb from "@/assets/fluent-emoji/herb.png";
import emojiBolt from "@/assets/fluent-emoji/high_voltage.png";
import emojiCoffee from "@/assets/fluent-emoji/hot_beverage.png";
import emojiKey from "@/assets/fluent-emoji/key.png";
import emojiLaptop from "@/assets/fluent-emoji/laptop.png";
import emojiLocked from "@/assets/fluent-emoji/locked.png";
import emojiMegaphone from "@/assets/fluent-emoji/megaphone.png";
import emojiMoneyBag from "@/assets/fluent-emoji/money_bag.png";
import emojiOctopus from "@/assets/fluent-emoji/octopus.png";
import emojiPackage from "@/assets/fluent-emoji/package.png";
import emojiPanda from "@/assets/fluent-emoji/panda.png";
import emojiRiceBall from "@/assets/fluent-emoji/rice_ball.png";
import emojiRobot from "@/assets/fluent-emoji/robot.png";
import emojiRocket from "@/assets/fluent-emoji/rocket.png";
import emojiShoppingBags from "@/assets/fluent-emoji/shopping_bags.png";
import emojiSparkles from "@/assets/fluent-emoji/sparkles.png";
import emojiTestTube from "@/assets/fluent-emoji/test_tube.png";
import emojiUnicorn from "@/assets/fluent-emoji/unicorn.png";
import emojiVideoGame from "@/assets/fluent-emoji/video_game.png";

export type ProfileAvatarStyle =
  | "onigiri"
  | "onigiri-solo"
  | "orb"
  | "monogram"
  | "os";

export type ProfileAvatarShape = "squircle" | "circle";

export const DEFAULT_AVATAR_STYLE: ProfileAvatarStyle = "onigiri";
export const DEFAULT_AVATAR_SHAPE: ProfileAvatarShape = "squircle";

export const PROFILE_AVATAR_STYLE_IDS: readonly ProfileAvatarStyle[] = [
  "onigiri",
  "onigiri-solo",
  "orb",
  "monogram",
  "os",
];

export const AVATAR_GLAZE_COLORS = [
  "#3F8E7B",
  "#3B6291",
  "#D47D52",
  "#7C5CBF",
  "#C28B2C",
  "#B8536B",
  "#2F8A9C",
  "#5C6670",
] as const;

export type PlatformCategory = "social" | "commerce" | "dev_ai" | "lifestyle";

export interface PlatformIconDef {
  slug: string;
  label: string;
  /** Simple Icons SVG path inside viewBox="0 0 24 24". */
  path: string;
  /** Normalized tint hex (darkened from harsh neon yellows for WCAG legibility). */
  hex: string;
  /** True for near-black monochrome logos whose glyph should adapt to theme text color. */
  monochrome?: boolean;
  category: PlatformCategory;
  keywords?: string;
}

/**
 * Curated offline brand icons from `simple-icons` (CC0-1.0, individual ES imports
 * so Rolldown tree-shakes unused entries; zero network/favicon requests).
 */
export const PLATFORM_ICONS: readonly PlatformIconDef[] = [
  // Social & Communication
  { slug: "google", label: "Google", path: siGoogle.path, hex: "#4285F4", category: "social" },
  { slug: "gmail", label: "Gmail", path: siGmail.path, hex: "#EA4335", category: "social", keywords: "mail email" },
  { slug: "youtube", label: "YouTube", path: siYoutube.path, hex: "#E52D27", category: "social", keywords: "video yt" },
  { slug: "x", label: "X", path: siX.path, hex: "#333A42", monochrome: true, category: "social", keywords: "twitter tweet" },
  { slug: "tiktok", label: "TikTok", path: siTiktok.path, hex: "#2A313A", monochrome: true, category: "social", keywords: "douyin tt" },
  { slug: "meta", label: "Meta", path: siMeta.path, hex: "#0467DF", category: "social", keywords: "ads business" },
  { slug: "facebook", label: "Facebook", path: siFacebook.path, hex: "#0866FF", category: "social", keywords: "fb" },
  { slug: "instagram", label: "Instagram", path: siInstagram.path, hex: "#D62976", category: "social", keywords: "ig ins" },
  { slug: "threads", label: "Threads", path: siThreads.path, hex: "#333A42", monochrome: true, category: "social" },
  { slug: "discord", label: "Discord", path: siDiscord.path, hex: "#5865F2", category: "social", keywords: "dc chat" },
  { slug: "telegram", label: "Telegram", path: siTelegram.path, hex: "#229ED9", category: "social", keywords: "tg" },
  { slug: "whatsapp", label: "WhatsApp", path: siWhatsapp.path, hex: "#1EA851", category: "social", keywords: "wa" },
  { slug: "reddit", label: "Reddit", path: siReddit.path, hex: "#FF4500", category: "social" },
  { slug: "pinterest", label: "Pinterest", path: siPinterest.path, hex: "#BD081C", category: "social" },
  { slug: "snapchat", label: "Snapchat", path: siSnapchat.path, hex: "#C89B00", category: "social" },
  { slug: "twitch", label: "Twitch", path: siTwitch.path, hex: "#9146FF", category: "social", keywords: "stream" },

  // E-Commerce, Payments & Crypto
  { slug: "shopee", label: "Shopee", path: siShopee.path, hex: "#EE4D2D", category: "commerce", keywords: "shop sea" },
  { slug: "shopify", label: "Shopify", path: siShopify.path, hex: "#5E8E3E", category: "commerce", keywords: "store" },
  { slug: "ebay", label: "eBay", path: siEbay.path, hex: "#E53238", category: "commerce" },
  { slug: "etsy", label: "Etsy", path: siEtsy.path, hex: "#D5641C", category: "commerce" },
  { slug: "aliexpress", label: "AliExpress", path: siAliexpress.path, hex: "#E62E04", category: "commerce" },
  { slug: "paypal", label: "PayPal", path: siPaypal.path, hex: "#005EA6", category: "commerce", keywords: "pay" },
  { slug: "stripe", label: "Stripe", path: siStripe.path, hex: "#635BFF", category: "commerce", keywords: "pay card" },
  { slug: "wise", label: "Wise", path: siWise.path, hex: "#2E8B57", category: "commerce", keywords: "bank transfer" },
  { slug: "binance", label: "Binance", path: siBinance.path, hex: "#C9960B", category: "commerce", keywords: "crypto bnb" },
  { slug: "coinbase", label: "Coinbase", path: siCoinbase.path, hex: "#0052FF", category: "commerce", keywords: "crypto" },
  { slug: "bitcoin", label: "Bitcoin", path: siBitcoin.path, hex: "#D97706", category: "commerce", keywords: "btc crypto" },
  { slug: "ethereum", label: "Ethereum", path: siEthereum.path, hex: "#5A6593", category: "commerce", keywords: "eth web3" },

  // Dev, Cloud, Mail & AI
  { slug: "github", label: "GitHub", path: siGithub.path, hex: "#2D333B", monochrome: true, category: "dev_ai", keywords: "git code" },
  { slug: "gitlab", label: "GitLab", path: siGitlab.path, hex: "#E24329", category: "dev_ai", keywords: "git" },
  { slug: "cloudflare", label: "Cloudflare", path: siCloudflare.path, hex: "#E06D14", category: "dev_ai", keywords: "cf dns" },
  { slug: "vercel", label: "Vercel", path: siVercel.path, hex: "#2D333B", monochrome: true, category: "dev_ai" },
  { slug: "claude", label: "Claude", path: siClaude.path, hex: "#C96442", category: "dev_ai", keywords: "ai llm" },
  { slug: "anthropic", label: "Anthropic", path: siAnthropic.path, hex: "#383530", monochrome: true, category: "dev_ai", keywords: "ai" },
  { slug: "gemini", label: "Gemini", path: siGooglegemini.path, hex: "#7B61B8", category: "dev_ai", keywords: "ai google" },
  { slug: "huggingface", label: "Hugging Face", path: siHuggingface.path, hex: "#C48A00", category: "dev_ai", keywords: "ai ml hf" },
  { slug: "protonmail", label: "Proton Mail", path: siProtonmail.path, hex: "#6D4AFF", category: "dev_ai", keywords: "email privacy" },
  { slug: "notion", label: "Notion", path: siNotion.path, hex: "#2F3437", monochrome: true, category: "dev_ai", keywords: "docs" },
  { slug: "figma", label: "Figma", path: siFigma.path, hex: "#A259FF", category: "dev_ai", keywords: "design" },

  // Devices & Media
  { slug: "apple", label: "Apple", path: siApple.path, hex: "#333A42", monochrome: true, category: "lifestyle", keywords: "icloud ios mac" },
  { slug: "steam", label: "Steam", path: siSteam.path, hex: "#2A475E", monochrome: true, category: "lifestyle", keywords: "game" },
  { slug: "spotify", label: "Spotify", path: siSpotify.path, hex: "#1AA34A", category: "lifestyle", keywords: "music" },
  { slug: "netflix", label: "Netflix", path: siNetflix.path, hex: "#D81F26", category: "lifestyle", keywords: "movie" },
  { slug: "airbnb", label: "Airbnb", path: siAirbnb.path, hex: "#E04A51", category: "lifestyle", keywords: "travel" },
];

export const PLATFORM_ICON_MAP: ReadonlyMap<string, PlatformIconDef> = new Map(
  PLATFORM_ICONS.map((item) => [item.slug, item])
);

export interface GenericIconDef {
  slug: string;
  labelKey: string;
  Icon: LucideIcon;
}

export const GENERIC_ICONS: readonly GenericIconDef[] = [
  { slug: "store", labelKey: "avatar.icons.store", Icon: Store },
  { slug: "shopping-bag", labelKey: "avatar.icons.shoppingBag", Icon: ShoppingBag },
  { slug: "megaphone", labelKey: "avatar.icons.megaphone", Icon: Megaphone },
  { slug: "wallet", labelKey: "avatar.icons.wallet", Icon: Wallet },
  { slug: "credit-card", labelKey: "avatar.icons.creditCard", Icon: CreditCard },
  { slug: "mail", labelKey: "avatar.icons.mail", Icon: Mail },
  { slug: "globe", labelKey: "avatar.icons.globe", Icon: Globe },
  { slug: "shield", labelKey: "avatar.icons.shield", Icon: Shield },
  { slug: "lock", labelKey: "avatar.icons.lock", Icon: Lock },
  { slug: "key", labelKey: "avatar.icons.key", Icon: KeyRound },
  { slug: "code", labelKey: "avatar.icons.code", Icon: Code2 },
  { slug: "bot", labelKey: "avatar.icons.bot", Icon: Bot },
  { slug: "sparkles", labelKey: "avatar.icons.sparkles", Icon: Sparkles },
  { slug: "cloud", labelKey: "avatar.icons.cloud", Icon: Cloud },
  { slug: "cpu", labelKey: "avatar.icons.cpu", Icon: Cpu },
  { slug: "rocket", labelKey: "avatar.icons.rocket", Icon: Rocket },
  { slug: "briefcase", labelKey: "avatar.icons.briefcase", Icon: Briefcase },
  { slug: "flask", labelKey: "avatar.icons.flask", Icon: FlaskConical },
  { slug: "star", labelKey: "avatar.icons.star", Icon: Star },
  { slug: "gamepad", labelKey: "avatar.icons.gamepad", Icon: Gamepad2 },
  { slug: "camera", labelKey: "avatar.icons.camera", Icon: Camera },
  { slug: "video", labelKey: "avatar.icons.video", Icon: Video },
  { slug: "music", labelKey: "avatar.icons.music", Icon: Music },
  { slug: "book", labelKey: "avatar.icons.book", Icon: BookOpen },
];

export const GENERIC_ICON_MAP: ReadonlyMap<string, GenericIconDef> = new Map(
  GENERIC_ICONS.map((item) => [item.slug, item])
);

export interface FluentEmojiDef {
  emoji: string;
  slug: string;
  label: string;
  src: string;
}

export const FLUENT_EMOJIS: readonly FluentEmojiDef[] = [
  { emoji: "🍙", slug: "rice_ball", label: "Onigiri", src: emojiRiceBall },
  { emoji: "🦊", slug: "fox", label: "Fox", src: emojiFox },
  { emoji: "🐱", slug: "cat_face", label: "Cat", src: emojiCatFace },
  { emoji: "🐼", slug: "panda", label: "Panda", src: emojiPanda },
  { emoji: "🦄", slug: "unicorn", label: "Unicorn", src: emojiUnicorn },
  { emoji: "🐙", slug: "octopus", label: "Octopus", src: emojiOctopus },
  { emoji: "🦋", slug: "butterfly", label: "Butterfly", src: emojiButterfly },
  { emoji: "🌿", slug: "herb", label: "Herb", src: emojiHerb },
  { emoji: "🍀", slug: "four_leaf_clover", label: "Clover", src: emojiClover },
  { emoji: "🌸", slug: "cherry_blossom", label: "Blossom", src: emojiCherryBlossom },
  { emoji: "🔥", slug: "fire", label: "Fire", src: emojiFire },
  { emoji: "⚡", slug: "high_voltage", label: "Bolt", src: emojiBolt },
  { emoji: "✨", slug: "sparkles", label: "Sparkles", src: emojiSparkles },
  { emoji: "💎", slug: "gem_stone", label: "Gem", src: emojiGem },
  { emoji: "🎯", slug: "bullseye", label: "Target", src: emojiBullseye },
  { emoji: "🚀", slug: "rocket", label: "Rocket", src: emojiRocket },
  { emoji: "🛍️", slug: "shopping_bags", label: "Shopping", src: emojiShoppingBags },
  { emoji: "💳", slug: "credit_card", label: "Card", src: emojiCreditCard },
  { emoji: "💰", slug: "money_bag", label: "Money", src: emojiMoneyBag },
  { emoji: "📣", slug: "megaphone", label: "Ads", src: emojiMegaphone },
  { emoji: "📦", slug: "package", label: "Package", src: emojiPackage },
  { emoji: "💼", slug: "briefcase", label: "Work", src: emojiBriefcase },
  { emoji: "💻", slug: "laptop", label: "Laptop", src: emojiLaptop },
  { emoji: "🤖", slug: "robot", label: "Bot", src: emojiRobot },
  { emoji: "🎮", slug: "video_game", label: "Game", src: emojiVideoGame },
  { emoji: "🧪", slug: "test_tube", label: "Lab", src: emojiTestTube },
  { emoji: "🔒", slug: "locked", label: "Lock", src: emojiLocked },
  { emoji: "🔑", slug: "key", label: "Key", src: emojiKey },
  { emoji: "🌍", slug: "globe", label: "Globe", src: emojiGlobe },
  { emoji: "☕", slug: "hot_beverage", label: "Coffee", src: emojiCoffee },
];

function stripVariationSelectors(input: string): string {
  return input.replace(/[\uFE0E\uFE0F]/g, "");
}

const FLUENT_EMOJI_LOOKUP = new Map<string, string>();
for (const entry of FLUENT_EMOJIS) {
  FLUENT_EMOJI_LOOKUP.set(entry.emoji, entry.src);
  FLUENT_EMOJI_LOOKUP.set(stripVariationSelectors(entry.emoji), entry.src);
}

export function resolveFluentEmojiUrl(glyph: string): string | null {
  return (
    FLUENT_EMOJI_LOOKUP.get(glyph) ??
    FLUENT_EMOJI_LOOKUP.get(stripVariationSelectors(glyph)) ??
    null
  );
}

export type ParsedAvatarIcon =
  | { kind: "platform"; slug: string }
  | { kind: "icon"; slug: string }
  | { kind: "emoji"; glyph: string };

export function parseAvatarIconToken(
  token: string | null | undefined
): ParsedAvatarIcon | null {
  if (!token) return null;
  const trimmed = token.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("platform:")) {
    const slug = trimmed.slice("platform:".length);
    return slug ? { kind: "platform", slug } : null;
  }
  if (trimmed.startsWith("icon:")) {
    const slug = trimmed.slice("icon:".length);
    return slug ? { kind: "icon", slug } : null;
  }
  if (trimmed.startsWith("emoji:")) {
    const glyph = trimmed.slice("emoji:".length);
    return glyph ? { kind: "emoji", glyph } : null;
  }
  return null;
}

/**
 * Extracts the first user-perceived grapheme cluster (handling ZWJ / VS16 emoji)
 * and strips disallowed control/HTML characters to match Rust validation.
 */
export function extractFirstEmojiToken(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  let first: string;
  if (typeof Intl !== "undefined" && "Segmenter" in Intl) {
    const seg = new Intl.Segmenter(undefined, { granularity: "grapheme" });
    const iter = seg.segment(trimmed)[Symbol.iterator]();
    first = iter.next().value?.segment ?? "";
  } else {
    first = Array.from(trimmed)[0] ?? "";
  }

  const cleaned = first.replace(/[\s<>"'&\\]/g, "");
  if (!cleaned) return null;
  const utf8Len = new TextEncoder().encode(cleaned).length;
  if (utf8Len > 32 || Array.from(cleaned).length > 8) {
    return null;
  }
  for (const ch of cleaned) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp < 0x20 || cp === 0x7f) return null;
  }
  return `emoji:${cleaned}`;
}

export function isProfileAvatarStyle(val: unknown): val is ProfileAvatarStyle {
  return (
    val === "onigiri" ||
    val === "onigiri-solo" ||
    val === "orb" ||
    val === "monogram" ||
    val === "os"
  );
}

export function isProfileAvatarShape(val: unknown): val is ProfileAvatarShape {
  return val === "squircle" || val === "circle";
}
