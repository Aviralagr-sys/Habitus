// Theme palettes and display checks. Kept free of three.js so the first screen never has to download it.
export interface ThemeColors {
  bg: string;
  tx: string;
  mu: string;
  ln: string;
  gl: string;
  sig: string;
  rest: string;
  vio: string;
  amb: string;
  st: string;
}

export const THEME_PALETTES = {
  dark: {
    bg: '#0a0e1f',
    tx: '#e9edfb',
    mu: '#98a2c3',
    ln: 'rgba(233,237,251,0.14)',
    gl: 'rgba(18,24,48,0.55)',
    sig: '#6ee7d0',
    rest: '#ff7a90',
    vio: '#8b7cff',
    amb: '#ffb454',
  },
  light: {
    bg: '#edf2f7',
    tx: '#0f172a',
    mu: '#475569',
    ln: 'rgba(15,23,42,0.12)',
    gl: 'rgba(255,255,255,0.92)',
    sig: '#0d9488',
    rest: '#e11d48',
    vio: '#6366f1',
    amb: '#d97706',
  },
};

/**
 * Checks if WebGL is supported in the current environment
 */
export function isWebGLAvailable(): boolean {
  try {
    const canvas = document.createElement('canvas');
    return !!(
      window.WebGLRenderingContext &&
      (canvas.getContext('webgl') || canvas.getContext('experimental-webgl'))
    );
  } catch {
    return false;
  }
}

/**
 * Checks if the user prefers reduced motion
 */
export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined') return false;
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

/**
 * Reads current theme from DOM
 */
export function isLightTheme(): boolean {
  if (typeof document === 'undefined') return false;
  const theme = document.documentElement.dataset.theme;
  if (theme) return theme === 'light';
  return !window.matchMedia('(prefers-color-scheme: dark)').matches;
}

/**
 * Returns typed theme colors for 3D and canvas shaders
 */
export function getActiveThemeColors(status: 'online' | 'offline' | 'warn' | string = 'online'): ThemeColors {
  const isLight = isLightTheme();
  const palette = isLight ? THEME_PALETTES.light : THEME_PALETTES.dark;
  const stColor =
    status === 'online'
      ? palette.sig
      : status === 'warn'
      ? palette.amb
      : palette.rest;

  return {
    ...palette,
    st: stColor,
  };
}
