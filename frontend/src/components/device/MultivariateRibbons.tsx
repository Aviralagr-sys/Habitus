import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';

export interface SelectedPeak {
  timeBin: string;
  metricGroup: string;
  zScore: number;
  tier: 'alert' | 'investigate' | 'log';
  timeIdx: number;
  groupIdx: number;
  overlappingEvent?: {
    name: string;
    label: string;
    notes?: string;
  } | null;
}

export interface HoveredPeak {
  timeBin: string;
  metricGroup: string;
  zScore: number;
  tier: 'alert' | 'investigate' | 'log';
}

interface MultivariateRibbonsProps {
  matrix: number[][]; // [timeBins][groups]
  groups: string[];
  timeBins: string[];
  threshold: number;
  activeGroups: Record<string, boolean>;
  onSelectPeak?: (peak: SelectedPeak) => void;
  onHoverPeak?: (peak: HoveredPeak | null) => void;
  resetTrigger?: number;
}

export const MultivariateRibbons: React.FC<MultivariateRibbonsProps> = ({
  matrix,
  groups,
  timeBins,
  threshold = 3.5,
  activeGroups,
  onSelectPeak,
  onHoverPeak,
  resetTrigger = 0,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const labelsContainerRef = useRef<HTMLDivElement | null>(null);
  const ringRef = useRef<HTMLDivElement | null>(null);
  const tipRef = useRef<HTMLDivElement | null>(null);

  // Live peak stats state
  const [peakStats, setPeakStats] = useState<{ peak: number; alerts: number }>({ peak: 0, alerts: 0 });

  // Data ref to avoid tearing in animation frame
  const dataRef = useRef({
    matrix,
    groups,
    timeBins,
    threshold,
    activeGroups,
    onSelectPeak,
    onHoverPeak,
  });

  useEffect(() => {
    dataRef.current = {
      matrix,
      groups,
      timeBins,
      threshold,
      activeGroups,
      onSelectPeak,
      onHoverPeak,
    };
  }, [matrix, groups, timeBins, threshold, activeGroups, onSelectPeak, onHoverPeak]);

  // Orbit camera parameters exactly from preview-metrics-settings.html
  const CAM0 = { th: -0.55, ph: 1.1, r: 19.5 };
  const camRef = useRef({ ...CAM0 });

  useEffect(() => {
    if (resetTrigger > 0) {
      camRef.current = { ...CAM0 };
    }
  }, [resetTrigger]);

  useEffect(() => {
    const container = containerRef.current;
    const canvas = canvasRef.current;
    const labelsBox = labelsContainerRef.current;
    const ringEl = ringRef.current;
    const tipEl = tipRef.current;
    if (!container || !canvas || !labelsBox) return;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        canvas,
        antialias: true,
        alpha: true,
        powerPreference: 'high-performance',
      });
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      renderer.setClearColor(0x000000, 0);
    } catch {
      return;
    }

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(38, 1, 0.1, 200);
    const target = new THREE.Vector3(0, 1.5, 0);

    // Exact constants from preview-metrics-settings.html
    const W = 15.5;
    const SP = 1.15;
    const HS = 0.52;
    const TAU = dataRef.current.threshold || 3.5;
    const N = 96;
    const NV = N + 2;

    const currentGroups = dataRef.current.groups.length > 0
      ? dataRef.current.groups
      : ['cpu', 'memory', 'disk_read', 'disk_write', 'net_in', 'net_out', 'connections', 'processes'];
    const G = currentGroups.length;
    const zpos = currentGroups.map((_, g) => (g - (G - 1) / 2) * SP);

    // Color gradient stops matching preview-metrics-settings.html
    const STOPS = [
      [0, 0.25, 0.56, 0.62],
      [1, 0.38, 0.90, 0.81],
      [2, 0.55, 0.51, 0.96],
      [3.2, 0.96, 0.73, 0.37],
      [3.5, 0.95, 0.44, 0.55],
    ];

    function lerp(a: number, b: number, t: number) {
      return a + (b - a) * t;
    }

    function colorFor(v: number, o: number[]) {
      if (v >= STOPS[STOPS.length - 1][0]) {
        const l = STOPS[STOPS.length - 1];
        o[0] = l[1]; o[1] = l[2]; o[2] = l[3];
        return;
      }
      for (let i = 1; i < STOPS.length; i++) {
        if (v <= STOPS[i][0]) {
          const a = STOPS[i - 1];
          const b = STOPS[i];
          const t = (v - a[0]) / (b[0] - a[0]);
          o[0] = lerp(a[1], b[1], t);
          o[1] = lerp(a[2], b[2], t);
          o[2] = lerp(a[3], b[3], t);
          return;
        }
      }
    }

    // Custom Shaders
    const vs = `
      attribute vec3 aColor;
      attribute float aFade;
      varying vec3 vC;
      varying float vF;
      varying float vX;
      void main() {
        vC = aColor;
        vF = aFade;
        vX = position.x;
        gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
      }
    `;

    const fs = `
      uniform float uW;
      uniform float uA;
      varying vec3 vC;
      varying float vF;
      varying float vX;
      void main() {
        float e = smoothstep(-uW * 0.5, -uW * 0.5 + 2.6, vX) * (1.0 - smoothstep(uW * 0.5 - 0.1, uW * 0.5 + 0.35, vX));
        gl_FragColor = vec4(vC, vF * uA * e);
      }
    `;

    function createShaderMat(a: number) {
      return new THREE.ShaderMaterial({
        vertexShader: vs,
        fragmentShader: fs,
        uniforms: { uW: { value: W }, uA: { value: a } },
        transparent: true,
        depthWrite: false,
        blending: THREE.AdditiveBlending,
        side: THREE.DoubleSide,
      });
    }

    const idx: number[] = [];
    for (let v = 0; v < NV - 1; v++) {
      idx.push(2 * v, 2 * v + 1, 2 * v + 2, 2 * v + 1, 2 * v + 3, 2 * v + 2);
    }

    const curtains: THREE.Mesh[] = [];
    const lines: THREE.Line[] = [];

    for (let g = 0; g < G; g++) {
      // Curtain mesh
      const cg = new THREE.BufferGeometry();
      cg.setAttribute('position', new THREE.BufferAttribute(new Float32Array(NV * 2 * 3), 3));
      cg.setAttribute('aColor', new THREE.BufferAttribute(new Float32Array(NV * 2 * 3), 3));
      const fade = new Float32Array(NV * 2);
      for (let i = 0; i < NV; i++) {
        fade[2 * i] = 0;
        fade[2 * i + 1] = 1;
      }
      cg.setAttribute('aFade', new THREE.BufferAttribute(fade, 1));
      cg.setIndex(idx);
      const cm = new THREE.Mesh(cg, createShaderMat(0.5));
      cm.frustumCulled = false;
      scene.add(cm);
      curtains.push(cm);

      // Crest line
      const lg = new THREE.BufferGeometry();
      lg.setAttribute('position', new THREE.BufferAttribute(new Float32Array(NV * 3), 3));
      lg.setAttribute('aColor', new THREE.BufferAttribute(new Float32Array(NV * 3), 3));
      const ones = new Float32Array(NV);
      ones.fill(1);
      lg.setAttribute('aFade', new THREE.BufferAttribute(ones, 1));
      const ln = new THREE.Line(lg, createShaderMat(1.0));
      ln.frustumCulled = false;
      scene.add(ln);
      lines.push(ln);
    }

    // Alert Sparkle Particles (Points)
    const pg = new THREE.BufferGeometry();
    pg.setAttribute('position', new THREE.BufferAttribute(new Float32Array(G * NV * 3), 3));
    pg.setAttribute('aColor', new THREE.BufferAttribute(new Float32Array(G * NV * 3), 3));
    pg.setAttribute('aSize', new THREE.BufferAttribute(new Float32Array(G * NV), 1));
    const pm = new THREE.ShaderMaterial({
      vertexShader: `
        attribute vec3 aColor;
        attribute float aSize;
        varying vec3 vC;
        varying float vX;
        uniform float uS;
        void main() {
          vC = aColor;
          vX = position.x;
          vec4 mv = modelViewMatrix * vec4(position, 1.0);
          gl_PointSize = aSize * uS / (-mv.z);
          gl_Position = projectionMatrix * mv;
        }
      `,
      fragmentShader: `
        uniform float uW;
        varying vec3 vC;
        varying float vX;
        void main() {
          float d = length(gl_PointCoord - vec2(0.5));
          float a = smoothstep(0.5, 0.0, d);
          float e = smoothstep(-uW * 0.5, -uW * 0.5 + 2.6, vX) * (1.0 - smoothstep(uW * 0.5 - 0.1, uW * 0.5 + 0.35, vX));
          gl_FragColor = vec4(vC, a * a * e);
        }
      `,
      uniforms: { uW: { value: W }, uS: { value: 300 } },
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
    const points = new THREE.Points(pg, pm);
    points.frustumCulled = false;
    scene.add(points);

    // Floor Grid (color: 0x8c82f5, opacity: 0.15)
    const zf = zpos[0] - 0.7;
    const zb = zpos[G - 1] + 0.7;
    const gridPos: number[] = [];
    for (let i = 0; i <= 8; i++) {
      const x = -W / 2 + (i * W) / 8;
      gridPos.push(x, 0, zf, x, 0, zb);
    }
    for (let i = 0; i <= G; i++) {
      const z = zf + ((zb - zf) * i) / G;
      gridPos.push(-W / 2, 0, z, W / 2, 0, z);
    }
    const fg = new THREE.BufferGeometry();
    fg.setAttribute('position', new THREE.Float32BufferAttribute(gridPos, 3));
    scene.add(
      new THREE.LineSegments(
        fg,
        new THREE.LineBasicMaterial({ color: 0x8c82f5, transparent: true, opacity: 0.15 })
      )
    );

    // Alert Line Frame (3.5 sigma threshold, color: 0xf2708b, opacity: 0.25)
    const ty = TAU * HS;
    const tp: number[] = [
      -W / 2, ty, zf,  W / 2, ty, zf,
      W / 2, ty, zf,   W / 2, ty, zb,
      W / 2, ty, zb,  -W / 2, ty, zb,
     -W / 2, ty, zb,  -W / 2, ty, zf,
    ];
    for (let i = 1; i < G; i++) {
      const zz = zf + ((zb - zf) * i) / G;
      tp.push(-W / 2, ty, zz, W / 2, ty, zz);
    }
    const tg = new THREE.BufferGeometry();
    tg.setAttribute('position', new THREE.Float32BufferAttribute(tp, 3));
    scene.add(
      new THREE.LineSegments(
        tg,
        new THREE.LineBasicMaterial({ color: 0xf2708b, transparent: true, opacity: 0.25 })
      )
    );

    // Labels setup
    labelsBox.innerHTML = '';
    const lblG: HTMLDivElement[] = [];
    const lblT: HTMLDivElement[] = [];

    function mkLabel(cls: string, txt?: string) {
      const d = document.createElement('div');
      d.className = 'rlbl ' + cls;
      if (txt) d.textContent = txt;
      labelsBox!.appendChild(d);
      return d;
    }

    currentGroups.forEach((n) => lblG.push(mkLabel('g', n)));
    for (let q = 0; q < 8; q++) lblT.push(mkLabel('t', ''));
    const lblTau = mkLabel('tau', `alert threshold ${TAU.toFixed(1)}σ`);
    const lblNow = mkLabel('now', 'now');

    const tmpV = new THREE.Vector3();
    const tmpP = { x: 0, y: 0, vis: true };

    function proj(x: number, y: number, z: number, out: { x: number; y: number; vis: boolean }) {
      tmpV.set(x, y, z).project(camera);
      out.x = (tmpV.x * 0.5 + 0.5) * container!.clientWidth;
      out.y = (-tmpV.y * 0.5 + 0.5) * container!.clientHeight;
      out.vis = tmpV.z < 1;
    }

    function place(el: HTMLElement, p: { x: number; y: number; vis: boolean }, dx = 0, dy = 0) {
      if (!p.vis) {
        el.style.display = 'none';
        return;
      }
      el.style.display = 'block';
      el.style.transform = `translate(${p.x + dx}px, ${p.y + dy}px)`;
    }

    // Resize handler
    const resize = () => {
      if (!container || !renderer) return;
      const w = container.clientWidth;
      const h = container.clientHeight;
      if (!w || !h) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      renderer.setSize(w, h, false);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      if (points) {
        (points.material as THREE.ShaderMaterial).uniforms.uS.value = Math.max(180, h * 0.62 * dpr);
      }
    };
    window.addEventListener('resize', resize);
    resize();

    // Mouse & Touch Orbit Controls
    let dragging = false;
    let dx0 = 0;
    let dy0 = 0;
    const mouse = { x: 0, y: 0 };
    let currentHover: {
      g: number;
      v: number;
      timeStr: string;
      timeBin: string;
      timeIdx: number;
      screenX: number;
      screenY: number;
    } | null = null;

    const onPointerDown = (e: PointerEvent) => {
      dragging = true;
      dx0 = e.clientX;
      dy0 = e.clientY;
      canvas.setPointerCapture(e.pointerId);
    };

    const onPointerMove = (e: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      mouse.x = e.clientX - rect.left;
      mouse.y = e.clientY - rect.top;

      if (dragging) {
        const dx = e.clientX - dx0;
        const dy = e.clientY - dy0;
        camRef.current.th -= dx * 0.006;
        camRef.current.ph = Math.max(0.1, Math.min(1.4, camRef.current.ph + dy * 0.005));
        dx0 = e.clientX;
        dy0 = e.clientY;
      }
    };

    const onPointerUp = () => {
      dragging = false;
    };

    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      camRef.current.r = Math.max(10, Math.min(30, camRef.current.r * (1 + e.deltaY * 0.001)));
    };

    const onClick = () => {
      if (currentHover && dataRef.current.onSelectPeak) {
        const grp = currentGroups[currentHover.g];
        const val = currentHover.v;
        const tier: 'alert' | 'investigate' | 'log' =
          val >= TAU ? 'alert' : val >= 2.0 ? 'investigate' : 'log';

        dataRef.current.onSelectPeak({
          timeBin: currentHover.timeBin,
          metricGroup: grp,
          zScore: val,
          tier,
          timeIdx: currentHover.timeIdx,
          groupIdx: currentHover.g,
        });
      }
    };

    canvas.addEventListener('pointerdown', onPointerDown);
    canvas.addEventListener('pointermove', onPointerMove);
    canvas.addEventListener('pointerup', onPointerUp);
    canvas.addEventListener('wheel', onWheel, { passive: false });
    canvas.addEventListener('click', onClick);

    // Animation & render loop
    let animId: number;
    let head = 104;
    const vals: Float32Array[] = [];
    for (let gi = 0; gi < G; gi++) vals.push(new Float32Array(NV));

    const col = [0, 0, 0];
    let statTimer = 0;

    const frame = () => {
      animId = requestAnimationFrame(frame);
      if (!renderer) return;

      head += 0.035;
      const kn = Math.floor(head);

      const cam = camRef.current;
      camera.position.set(
        target.x + cam.r * Math.cos(cam.ph) * Math.sin(cam.th),
        target.y + cam.r * Math.sin(cam.ph),
        target.z + cam.r * Math.cos(cam.ph) * Math.cos(cam.th)
      );
      camera.lookAt(target);

      let pPeak = 0;
      let pAlert = 0;

      const pa = points.geometry.attributes.position.array as Float32Array;
      const ca = points.geometry.attributes.aColor.array as Float32Array;
      const sa = points.geometry.attributes.aSize.array as Float32Array;
      let pi = 0;

      const liveMatrix = dataRef.current.matrix;
      const liveTimeBins = dataRef.current.timeBins;
      const activeMap = dataRef.current.activeGroups;
      const numBins = liveTimeBins.length;

      for (let g = 0; g < G; g++) {
        const grpName = currentGroups[g];
        const isVis = activeMap[grpName] !== false;

        const cpos = curtains[g].geometry.attributes.position.array as Float32Array;
        const ccol = curtains[g].geometry.attributes.aColor.array as Float32Array;
        const lpos = lines[g].geometry.attributes.position.array as Float32Array;
        const lcol = lines[g].geometry.attributes.aColor.array as Float32Array;
        const z = zpos[g];

        for (let j = 0; j < NV; j++) {
          let x = W / 2 - (j - 1) * (W / (N - 1));
          // Real anomaly scores only: bins with no data stay flat at zero, nothing is invented.
          let v = 0;
          if (j === 0) {
            x = W / 2 + 0.35;
          } else if (j === NV - 1) {
            x = -W / 2 - 0.35;
          }
          if (numBins > 0 && liveMatrix && liveMatrix.length > 0) {
            const fraction = Math.max(0, Math.min(1, (j - 1) / (N - 1)));
            const b = Math.floor((1 - fraction) * (numBins - 1));
            const row = liveMatrix[b];
            if (row && row[g] !== undefined && row[g] > 0) v = row[g];
          }

          const y = isVis ? v * HS : 0;
          vals[g][j] = v;

          if (isVis && v > pPeak) pPeak = v;
          if (isVis && v >= TAU) pAlert++;

          colorFor(v, col);

          // Curtain vertices
          const cIdx = j * 6;
          cpos[cIdx] = x; cpos[cIdx + 1] = 0; cpos[cIdx + 2] = z;
          cpos[cIdx + 3] = x; cpos[cIdx + 4] = y; cpos[cIdx + 5] = z;
          ccol[cIdx] = col[0]; ccol[cIdx + 1] = col[1]; ccol[cIdx + 2] = col[2];
          ccol[cIdx + 3] = col[0]; ccol[cIdx + 4] = col[1]; ccol[cIdx + 5] = col[2];

          // Line vertices
          const lIdx = j * 3;
          lpos[lIdx] = x; lpos[lIdx + 1] = y; lpos[lIdx + 2] = z;
          lcol[lIdx] = col[0]; lcol[lIdx + 1] = col[1]; lcol[lIdx + 2] = col[2];

          // Sparkle Particle point
          pa[pi * 3] = x;
          pa[pi * 3 + 1] = y;
          pa[pi * 3 + 2] = z;
          ca[pi * 3] = col[0];
          ca[pi * 3 + 1] = col[1];
          ca[pi * 3 + 2] = col[2];
          sa[pi] = isVis && v >= TAU ? 26 : 0;
          pi++;
        }

        curtains[g].geometry.attributes.position.needsUpdate = true;
        curtains[g].geometry.attributes.aColor.needsUpdate = true;
        lines[g].geometry.attributes.position.needsUpdate = true;
        lines[g].geometry.attributes.aColor.needsUpdate = true;
      }

      points.geometry.attributes.position.needsUpdate = true;
      points.geometry.attributes.aColor.needsUpdate = true;
      points.geometry.attributes.aSize.needsUpdate = true;

      // Update stat chips periodically
      statTimer++;
      if (statTimer % 15 === 0) {
        setPeakStats({ peak: Math.round(pPeak * 100) / 100, alerts: pAlert });
      }

      // Project channel labels
      for (let g = 0; g < G; g++) {
        proj(W / 2 + 0.4, 0, zpos[g], tmpP);
        const isVis = activeMap[currentGroups[g]] !== false;
        lblG[g].style.opacity = isVis ? '1' : '0.2';
        place(lblG[g], tmpP, 10, -6);
      }

      proj(-W / 2, TAU * HS, zpos[0] - 0.7, tmpP);
      place(lblTau, tmpP, 10, -12);

      proj(W / 2, 0, zpos[0] - 0.7, tmpP);
      place(lblNow, tmpP, -10, -14);

      // Time ticks along front
      for (let q = 0; q < 8; q++) {
        const fraction = q / 7;
        const x = -W / 2 + fraction * W;
        proj(x, 0, zpos[G - 1] + 0.8, tmpP);

        if (numBins > 0 && liveTimeBins.length > 0) {
          const bIdx = Math.floor(fraction * (numBins - 1));
          const tIso = liveTimeBins[bIdx];
          const d = tIso ? new Date(tIso) : new Date();
          lblT[q].textContent = d.toLocaleTimeString('en-IN', {
            timeZone: 'Asia/Kolkata',
            hour: '2-digit',
            minute: '2-digit',
          });
        } else {
          const binK = Math.floor(kn - (1 - fraction) * (N - 1));
          const t = (((480 + binK * 5) % 1440) + 1440) % 1440;
          const pad = (n: number) => (n < 10 ? '0' : '') + n;
          lblT[q].textContent = `${pad(Math.floor(t / 60))}:${pad(t % 60)}`;
        }
        place(lblT[q], tmpP, -14, 4);
      }

      // Hit test for nearest peak
      let newHover: typeof currentHover = null;
      let bestDist = 36;

      for (let g = 0; g < G; g++) {
        if (activeMap[currentGroups[g]] === false) continue;
        for (let j = 1; j < NV - 1; j++) {
          const v = vals[g][j];
          if (v < 1.0) continue;
          const x = W / 2 - (j - 1) * (W / (N - 1));
          const y = v * HS;
          const z = zpos[g];
          proj(x, y, z, tmpP);
          if (!tmpP.vis) continue;
          const d = Math.hypot(tmpP.x - mouse.x, tmpP.y - mouse.y);
          if (d < bestDist) {
            bestDist = d;
            let timeStr = '';
            let timeBin = '';
            let binIdx = 0;

            if (numBins > 0 && liveTimeBins.length > 0) {
              const fraction = Math.max(0, Math.min(1, (j - 1) / (N - 1)));
              binIdx = Math.floor((1 - fraction) * (numBins - 1));
              timeBin = liveTimeBins[binIdx] || new Date().toISOString();
              timeStr = new Date(timeBin).toLocaleTimeString('en-IN', {
                timeZone: 'Asia/Kolkata',
                hour: '2-digit',
                minute: '2-digit',
              });
            } else {
              const binK = Math.floor(kn - (j - 1));
              const t = (((480 + binK * 5) % 1440) + 1440) % 1440;
              const pad = (n: number) => (n < 10 ? '0' : '') + n;
              timeStr = `${pad(Math.floor(t / 60))}:${pad(t % 60)}`;
              timeBin = new Date().toISOString();
            }

            newHover = {
              g,
              v,
              timeStr,
              timeBin,
              timeIdx: binIdx,
              screenX: tmpP.x,
              screenY: tmpP.y,
            };
          }
        }
      }

      currentHover = newHover;
      if (currentHover) {
        if (ringEl) {
          ringEl.style.display = 'block';
          ringEl.style.transform = `translate(${currentHover.screenX}px, ${currentHover.screenY}px)`;
        }
        if (tipEl) {
          tipEl.style.display = 'block';
          tipEl.textContent = `${currentGroups[currentHover.g]} · ${currentHover.v.toFixed(2)}σ at ${currentHover.timeStr}`;
          tipEl.style.transform = `translate(${currentHover.screenX + 14}px, ${currentHover.screenY - 30}px)`;
        }
        if (dataRef.current.onHoverPeak) {
          const val = currentHover.v;
          const tier: 'alert' | 'investigate' | 'log' =
            val >= TAU ? 'alert' : val >= 2.0 ? 'investigate' : 'log';
          dataRef.current.onHoverPeak({
            timeBin: currentHover.timeBin,
            metricGroup: currentGroups[currentHover.g],
            zScore: val,
            tier,
          });
        }
      } else {
        if (ringEl) ringEl.style.display = 'none';
        if (tipEl) tipEl.style.display = 'none';
        if (dataRef.current.onHoverPeak) {
          dataRef.current.onHoverPeak(null);
        }
      }

      renderer.render(scene, camera);
    };

    animId = requestAnimationFrame(frame);

    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener('resize', resize);
      canvas.removeEventListener('pointerdown', onPointerDown);
      canvas.removeEventListener('pointermove', onPointerMove);
      canvas.removeEventListener('pointerup', onPointerUp);
      canvas.removeEventListener('wheel', onWheel);
      canvas.removeEventListener('click', onClick);

      curtains.forEach((c) => {
        c.geometry.dispose();
        if (Array.isArray(c.material)) c.material.forEach((m) => m.dispose());
        else c.material.dispose();
      });
      lines.forEach((l) => {
        l.geometry.dispose();
        if (Array.isArray(l.material)) l.material.forEach((m) => m.dispose());
        else l.material.dispose();
      });
      points.geometry.dispose();
      (points.material as THREE.Material).dispose();
      renderer.dispose();
    };
  }, []);

  return (
    <div className="ribbon-stage" ref={containerRef}>
      <canvas ref={canvasRef} />
      <div className="ribbon-labels" ref={labelsContainerRef} />
      <div className="ribbon-ring" ref={ringRef} style={{ display: 'none' }} />
      <div className="ribbon-tip" ref={tipRef} style={{ display: 'none' }} />

      {/* Internal In-Canvas Gradient Legend Bar directly from preview-metrics-settings.html */}
      <div className="absolute left-3.5 bottom-3.5 z-20 flex items-center gap-2.5 px-3.5 py-2 rounded-full bg-[var(--gl)] border border-[var(--ln)] backdrop-blur-md text-[11px] font-mono text-[var(--mu)] shadow-lg pointer-events-none">
        <span className="font-semibold text-[var(--tx)]">Scale:</span>
        <div
          className="w-28 h-2 rounded-full"
          style={{
            background: 'linear-gradient(90deg, #3f8f9e 0%, var(--sig) 28%, var(--vio) 58%, var(--amb) 88%, var(--rest) 100%)',
          }}
        />
        <span>&lt; 1.0σ</span>
        <span>•</span>
        <span className="text-[var(--vio)]">1.0–2.0σ</span>
        <span>•</span>
        <span className="text-[var(--amb)]">2.0–3.5σ</span>
        <span>•</span>
        <span className="text-[var(--rest)] font-bold">&ge; 3.5σ Alert</span>
      </div>

      {/* Stat Chips directly in canvas (Peak and Alerts) */}
      <div className="absolute top-3.5 right-3.5 z-20 flex items-center gap-2 pointer-events-none">
        <div className="px-3 py-1 rounded-full bg-[var(--gl)] border border-[var(--ln)] backdrop-blur-md text-[11px] font-mono flex items-center gap-1.5 shadow-md">
          <span className="text-[var(--mu)]">Max Peak:</span>
          <span className="font-bold text-[var(--tx)]">{peakStats.peak.toFixed(2)}σ</span>
        </div>
        <div className="px-3 py-1 rounded-full bg-[var(--gl)] border border-[var(--ln)] backdrop-blur-md text-[11px] font-mono flex items-center gap-1.5 shadow-md">
          <span className="text-[var(--mu)]">Active Alerts:</span>
          <span className={`font-bold ${peakStats.alerts > 0 ? 'text-[var(--rest)] animate-pulse' : 'text-emerald-400'}`}>
            {peakStats.alerts}
          </span>
        </div>
      </div>
    </div>
  );
};
