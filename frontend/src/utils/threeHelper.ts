import * as THREE from 'three';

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

/**
 * Creates and configures a Three.js WebGLRenderer adhering to the platform specs
 */
export function createStandardRenderer(canvas: HTMLCanvasElement): THREE.WebGLRenderer {
  const renderer = new THREE.WebGLRenderer({
    canvas,
    antialias: true,
    alpha: true,
    powerPreference: 'high-performance',
  });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  return renderer;
}

/**
 * Recursive disposal helper to eliminate GPU memory leaks
 */
export function disposeScene(obj: THREE.Object3D | null) {
  if (!obj) return;

  obj.traverse((child: THREE.Object3D) => {
    if ((child as THREE.Mesh).isMesh || (child as THREE.Points).isPoints) {
      const mesh = child as THREE.Mesh;
      if (mesh.geometry) {
        mesh.geometry.dispose();
      }

      if (mesh.material) {
        if (Array.isArray(mesh.material)) {
          mesh.material.forEach((mat) => {
            disposeMaterial(mat);
          });
        } else {
          disposeMaterial(mesh.material);
        }
      }
    }
  });

  while (obj.children.length > 0) {
    obj.remove(obj.children[0]);
  }
}

function disposeMaterial(mat: THREE.Material) {
  // Dispose textures attached to material
  const record = mat as unknown as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    const value = record[key];
    if (value && typeof value === 'object' && (value as THREE.Texture).isTexture) {
      (value as THREE.Texture).dispose();
    }
  }
  mat.dispose();
}

/**
 * Touch / Pointer interaction helper that allows horizontal drag while preserving vertical scrolling
 */
export function attachTouchOrbit(
  element: HTMLElement,
  onRotate: (deltaX: number, deltaY: number) => void
): () => void {
  let isDragging = false;
  let startX = 0;
  let startY = 0;
  let isVerticalScroll = false;

  const onPointerDown = (e: PointerEvent) => {
    isDragging = true;
    startX = e.clientX;
    startY = e.clientY;
    isVerticalScroll = false;
    element.setPointerCapture(e.pointerId);
  };

  const onPointerMove = (e: PointerEvent) => {
    if (!isDragging) return;
    const dx = e.clientX - startX;
    const dy = e.clientY - startY;

    // Check if initial gesture is predominantly vertical (allow page scroll)
    if (!isVerticalScroll && Math.abs(dy) > Math.abs(dx) && Math.abs(dy) > 10) {
      isVerticalScroll = true;
      return;
    }

    if (!isVerticalScroll) {
      onRotate(dx, dy);
      startX = e.clientX;
      startY = e.clientY;
    }
  };

  const onPointerUp = (e: PointerEvent) => {
    isDragging = false;
    isVerticalScroll = false;
    try {
      element.releasePointerCapture(e.pointerId);
    } catch {
      // Ignore if pointer capture already cleared
    }
  };

  element.addEventListener('pointerdown', onPointerDown);
  element.addEventListener('pointermove', onPointerMove);
  element.addEventListener('pointerup', onPointerUp);
  element.addEventListener('pointercancel', onPointerUp);

  return () => {
    element.removeEventListener('pointerdown', onPointerDown);
    element.removeEventListener('pointermove', onPointerMove);
    element.removeEventListener('pointerup', onPointerUp);
    element.removeEventListener('pointercancel', onPointerUp);
  };
}
