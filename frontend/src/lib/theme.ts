export type ThemePreference = 'dark' | 'light' | 'system';
export type ResolvedTheme = 'dark' | 'light';
export type DensityPreference = 'standard' | 'compact';
export type MotionPreference = 'system' | 'reduce';

const THEME_KEY = 'wallphp.theme';
const DENSITY_KEY = 'wallphp.density';
const MOTION_KEY = 'wallphp.motion';
const RAIL_KEY = 'wallphp.railCollapsed';

function safeGet(key: string): string | null {
  try {
    return typeof localStorage !== 'undefined' ? localStorage.getItem(key) : null;
  } catch {
    return null;
  }
}

function safeSet(key: string, value: string): void {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(key, value);
    }
  } catch {
    // Ignore storage quota or sandbox restrictions.
  }
}

export function loadThemePreference(): ThemePreference {
  const saved = safeGet(THEME_KEY);
  if (saved === 'dark' || saved === 'light' || saved === 'system') return saved;
  return 'dark';
}

export function resolveTheme(pref: ThemePreference): ResolvedTheme {
  if (pref === 'dark' || pref === 'light') return pref;
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  return 'dark';
}

export function applyTheme(pref: ThemePreference): ResolvedTheme {
  safeSet(THEME_KEY, pref);
  const resolved = resolveTheme(pref);
  if (typeof document !== 'undefined') {
    document.documentElement.setAttribute('data-theme', resolved);
  }
  return resolved;
}

export function loadDensityPreference(): DensityPreference {
  return safeGet(DENSITY_KEY) === 'compact' ? 'compact' : 'standard';
}

export function applyDensity(density: DensityPreference): void {
  safeSet(DENSITY_KEY, density);
  if (typeof document !== 'undefined') {
    document.documentElement.setAttribute('data-density', density);
  }
}

export function loadMotionPreference(): MotionPreference {
  return safeGet(MOTION_KEY) === 'reduce' ? 'reduce' : 'system';
}

export function applyMotion(motion: MotionPreference): void {
  safeSet(MOTION_KEY, motion);
  if (typeof document !== 'undefined') {
    document.documentElement.setAttribute('data-reduced-motion', motion === 'reduce' ? 'true' : 'false');
  }
}

export function loadRailCollapsed(): boolean {
  return safeGet(RAIL_KEY) === 'true';
}

export function saveRailCollapsed(collapsed: boolean): void {
  safeSet(RAIL_KEY, collapsed ? 'true' : 'false');
}
