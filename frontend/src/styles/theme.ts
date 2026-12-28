import { BrandVariants, Theme, createDarkTheme, createLightTheme } from "@fluentui/react-components";

// Cyan-steel brand ramp — the product's accent identity. Generated from one hue
// so Fluent components (buttons, badges, links, selection) stop reading as the
// default Fluent blue and match the shell's design language.
function hex(h: number, s: number, l: number): string {
  s /= 100; l /= 100;
  const k = (n: number) => (n + h / 30) % 12;
  const a = s * Math.min(l, 1 - l);
  const ch = (n: number) => {
    const v = Math.round(255 * (l - a * Math.max(-1, Math.min(k(n) - 3, 9 - k(n), 1))));
    return v.toString(16).padStart(2, "0");
  };
  return `#${ch(0)}${ch(8)}${ch(4)}`;
}

function lightnessOf(h: string): number {
  const r = parseInt(h.slice(1, 3), 16) / 255, g = parseInt(h.slice(3, 5), 16) / 255, b = parseInt(h.slice(5, 7), 16) / 255;
  return ((Math.max(r, g, b) + Math.min(r, g, b)) / 2) * 100;
}

const BRAND = 199; // accent hue
const N = 214; // neutral slate hue, matches --h in tokens.css

const brand: BrandVariants = {
  10: hex(BRAND, 72, 8), 20: hex(BRAND, 72, 12), 30: hex(BRAND, 72, 17), 40: hex(BRAND, 72, 22),
  50: hex(BRAND, 70, 28), 60: hex(BRAND, 70, 33), 70: hex(BRAND, 70, 38), 80: hex(BRAND, 70, 43),
  90: hex(BRAND, 70, 48), 100: hex(BRAND, 70, 53), 110: hex(BRAND, 72, 58), 120: hex(BRAND, 74, 64),
  130: hex(BRAND, 76, 70), 140: hex(BRAND, 80, 78), 150: hex(BRAND, 84, 86), 160: hex(BRAND, 88, 93),
};

// Re-tint the WHOLE Fluent neutral ramp to slate (hue 214). Each token keeps its
// own lightness, so contrast is unchanged — only the hue shifts grey -> slate,
// matching the shell (tokens.css). Non-hex tokens (rgba shadows) are left alone.
function slate(theme: Theme): Theme {
  const out: Record<string, unknown> = { ...theme };
  for (const [k, v] of Object.entries(out)) {
    if (k.startsWith("colorNeutral") && typeof v === "string" && /^#[0-9a-fA-F]{6}$/.test(v)) {
      out[k] = hex(N, 14, lightnessOf(v));
    }
  }
  return out as Theme;
}

export const sentinelDark: Theme = slate(createDarkTheme(brand));
export const sentinelLight: Theme = slate(createLightTheme(brand));
