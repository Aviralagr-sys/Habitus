import React, { useEffect, useRef, useState, useMemo, useCallback } from 'react';
import * as THREE from 'three';
import { useTelemetry } from '../../hooks/useTelemetry';
import { useTheme } from '../../hooks/useTheme';
import type { DashboardView } from '../../types/telemetry';
import { Layers, RotateCcw, ChevronLeft, ExternalLink, ArrowRight } from 'lucide-react';

interface DeviceExplorerProps {
  onNavigate?: (view: DashboardView) => void;
}

type SubsystemKey = 'cpu' | 'ram' | 'storage' | 'network';

interface SubsystemInfo {
  id: SubsystemKey;
  n: string;
  v: number | string;
  u: string;
  p: number;
  sub: string;
  m: string;
  w: boolean;
  f: [string, string][];
}

const PAL = {
  dark: { on: '#6ee7d0', off: '#ff7a90', vio: '#8b7cff', amb: '#ffb454' },
  light: { on: '#0f9d8a', off: '#d6455d', vio: '#5b4bd6', amb: '#b86e00' },
};

const FC = {
  dark: { shell: new THREE.Color('#141a36'), comp: new THREE.Color('#222b5c') },
  light: { shell: new THREE.Color('#dde2f3'), comp: new THREE.Color('#bfc8e8') },
};

const SEED: Record<SubsystemKey, number> = { cpu: 1, ram: 2, storage: 3, network: 4 };
const ORDER: SubsystemKey[] = ['cpu', 'ram', 'storage', 'network'];

export const DeviceExplorer: React.FC<DeviceExplorerProps> = ({ onNavigate }) => {
  const { devices, selectedDevice, latestTelemetry } = useTelemetry();
  const { theme } = useTheme();

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const tipRef = useRef<HTMLDivElement | null>(null);

  const [selectedSubsystem, setSelectedSubsystem] = useState<SubsystemKey | null>(null);
  const [hoveredSubsystem, setHoveredSubsystem] = useState<SubsystemKey | null>(null);
  const [isExploded, setIsExploded] = useState<boolean>(false);

  // References to communicate with Three.js animation loop without rebuilding scene
  const loopRef = useRef<{
    setExploded: (v: boolean) => void;
    setSelected: (id: SubsystemKey | null) => void;
    setHovered: (id: SubsystemKey | null) => void;
    resetCamera: () => void;
    updateStatus: (online: boolean, hostName: string) => void;
  } | null>(null);

  const activeDevice = devices.find((d) => d.device_id === selectedDevice) || devices[0];
  const hostName = activeDevice?.device_id || 'No device';

  const now = Date.now();
  const lastSampleMs = activeDevice?.last_sample ? new Date(activeDevice.last_sample).getTime() : 0;
  const isOnline =
    latestTelemetry?.status === 'online' ||
    (lastSampleMs > 0 && now - lastSampleMs < 120000);

  // Real readings only. With no sample yet the scene shows zeros and every card says "No live reading".
  const hasData = !!latestTelemetry;
  const mt = latestTelemetry?.metrics ?? {};
  const cpuPercent = mt['cpu.percent_total'] ?? 0;
  const memPercent = mt['mem.percent'] ?? 0;
  const diskPercent = mt['disk.usage_percent_max'] ?? mt['disk.usage_percent_root'] ?? 0;
  const swapPercent = mt['swap.percent'];
  const netRateRaw =
    (latestTelemetry?.rates['net.bytes_sent_rate'] || 0) +
    (latestTelemetry?.rates['net.bytes_recv_rate'] || 0);
  const netRateKb = Math.round(netRateRaw / 1024);

  const logicalCores = mt['cpu.count_logical'] ?? activeDevice?.info?.cpu_count ?? 0;
  const memTotalBytes = mt['mem.total'] ?? activeDevice?.info?.ram_total ?? 0;
  const memTotalGb = memTotalBytes ? (memTotalBytes / 1073741824).toFixed(1) : '—';
  const cadence = latestTelemetry?.interval_s ? `${latestTelemetry.interval_s} s` : '—';
  const platform = String(activeDevice?.info?.platform ?? activeDevice?.info?.os ?? '—');
  const noReading = 'No live reading yet.';

  // Limits match the alert monitor (CPU 85, memory 90, disk 90).
  const subsystemsData: Record<SubsystemKey, SubsystemInfo> = useMemo(() => ({
    cpu: {
      id: 'cpu',
      n: 'Processor',
      v: Number(cpuPercent.toFixed(1)),
      u: '%',
      p: Math.min(100, Math.max(0, cpuPercent)),
      sub: logicalCores ? `${logicalCores} logical cores` : 'Core count not reported',
      m: !hasData ? noReading : cpuPercent >= 85 ? 'Above the CPU alert limit (85%).' : 'Within the normal range.',
      w: cpuPercent >= 85,
      f: [
        ['Logical cores', logicalCores ? `${logicalCores}` : '—'],
        ['Sample cadence', cadence],
        ['Platform', platform],
      ],
    },
    ram: {
      id: 'ram',
      n: 'Memory',
      v: Number(memPercent.toFixed(1)),
      u: '%',
      p: Math.min(100, Math.max(0, memPercent)),
      sub: memTotalGb === '—' ? 'Installed size not reported' : `${memTotalGb} GB installed`,
      m: !hasData ? noReading : memPercent >= 90 ? 'Above the memory alert limit (90%).' : 'Within the normal range.',
      w: memPercent >= 90,
      f: [
        ['In use', hasData ? `${memPercent.toFixed(1)}%` : '—'],
        ['Installed RAM', memTotalGb === '—' ? '—' : `${memTotalGb} GB`],
        ['Swap in use', typeof swapPercent === 'number' ? `${swapPercent.toFixed(1)}%` : '—'],
      ],
    },
    storage: {
      id: 'storage',
      n: 'Storage',
      v: Number(diskPercent.toFixed(1)),
      u: '%',
      p: Math.min(100, Math.max(0, diskPercent)),
      sub: 'Fullest volume',
      m: !hasData ? noReading : diskPercent >= 90 ? 'Above the disk-space alert limit (90%).' : 'Plenty of space left.',
      w: diskPercent >= 90,
      f: [
        ['Used', hasData ? `${diskPercent.toFixed(1)}%` : '—'],
        ['Free', hasData ? `${(100 - diskPercent).toFixed(1)}%` : '—'],
      ],
    },
    network: {
      id: 'network',
      n: 'Network',
      v: netRateKb,
      u: ' KB/s',
      p: Math.min(100, Math.max(8, netRateKb)),
      sub: 'Throughput, all interfaces',
      m: !hasData ? noReading : netRateKb > 2000 ? 'Heavy transfer in progress.' : 'Quiet.',
      w: false,
      f: [
        ['Throughput', hasData ? `${netRateKb} KB/s` : '—'],
        ['Sample cadence', cadence],
      ],
    },
  }), [cpuPercent, memPercent, diskPercent, netRateKb, logicalCores, memTotalGb, swapPercent, hasData, cadence, platform]);

  // Sync state into Three.js loop
  useEffect(() => {
    if (loopRef.current) {
      loopRef.current.updateStatus(isOnline, hostName);
    }
  }, [isOnline, hostName]);

  useEffect(() => {
    if (loopRef.current) {
      loopRef.current.setSelected(selectedSubsystem);
    }
  }, [selectedSubsystem]);

  useEffect(() => {
    if (loopRef.current) {
      loopRef.current.setHovered(hoveredSubsystem);
    }
  }, [hoveredSubsystem]);

  const handleToggleExplode = useCallback(() => {
    const next = !isExploded;
    setIsExploded(next);
    if (loopRef.current) {
      loopRef.current.setExploded(next);
    }
  }, [isExploded]);

  const handleReset = useCallback(() => {
    setIsExploded(false);
    setSelectedSubsystem(null);
    if (loopRef.current) {
      loopRef.current.resetCamera();
    }
  }, []);

  // Initialize Three.js scene
  useEffect(() => {
    const cv = canvasRef.current;
    if (!cv) return;
    const canvas: HTMLCanvasElement = cv;

    let renderer: THREE.WebGLRenderer | null = null;
    try {
      renderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: true });
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    } catch {
      return;
    }

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(40, 1, 0.1, 100);

    const amb = new THREE.AmbientLight(0xffffff, 0.55);
    const keyLight = new THREE.DirectionalLight(0xffffff, 0.9);
    const p1 = new THREE.PointLight(0x8b7cff, 1.3, 40);
    const p2 = new THREE.PointLight(0xff7a90, 1.3, 40);
    keyLight.position.set(5, 9, 6);
    p1.position.set(-7, 3, 5);
    p2.position.set(7, 2, -5);
    scene.add(amb, keyLight, p1, p2);

    interface MeshObj {
      m: THREE.Mesh;
      e: THREE.LineSegments;
      kind: 'shell' | 'comp';
      sel: SubsystemKey | null;
      op: number;
      h: number;
      d: number;
    }

    const meshes: MeshObj[] = [];
    const pick: THREE.Mesh[] = [];
    const groups: Record<string, THREE.Group> = {};

    function grp(id: string, x: number, z: number, y0: number, y1: number, sel: SubsystemKey | null, z1?: number) {
      const g = new THREE.Group();
      g.position.set(x, y0, z);
      g.userData = {
        p0: new THREE.Vector3(x, y0, z),
        p1: new THREE.Vector3(x, y1, z1 === undefined ? z : z1),
        sel,
      };
      scene.add(g);
      groups[id] = g;
      return g;
    }

    function add(
      g: THREE.Group,
      w: number,
      h: number,
      d: number,
      x: number,
      y: number,
      z: number,
      kind: 'shell' | 'comp',
      op: number,
      geo?: THREE.BufferGeometry
    ) {
      const gm = geo || new THREE.BoxGeometry(w, h, d);
      const m = new THREE.Mesh(
        gm,
        new THREE.MeshStandardMaterial({
          roughness: 0.4,
          metalness: 0.45,
          transparent: true,
          opacity: op,
          emissive: 0x000000,
        })
      );
      m.position.set(x, y, z);
      const e = new THREE.LineSegments(
        new THREE.EdgesGeometry(gm),
        new THREE.LineBasicMaterial({ transparent: true })
      );
      m.add(e);
      g.add(m);
      const o: MeshObj = { m, e, kind, sel: g.userData.sel, op, h: 0, d: 1 };
      meshes.push(o);
      if (o.sel) {
        m.userData.sel = o.sel;
        pick.push(m);
      }
      return m;
    }

    // Build Laptop Model Components
    let g = grp('base', 0, 0, 0, -1.3, null);
    add(g, 6, 0.12, 4, 0, 0, 0, 'shell', 0.5);

    g = grp('batt', 0, 1.0, 0.16, -0.45, null);
    add(g, 3.4, 0.14, 1.3, 0, 0, 0, 'shell', 0.7);

    g = grp('board', 0, 0, 0.5, 0.55, null);
    add(g, 5.5, 0.06, 3.5, 0, 0, 0, 'comp', 0.9);

    g = grp('cpu', -0.9, -0.5, 0.6, 2.4, 'cpu');
    add(g, 0.8, 0.14, 0.8, 0, 0.06, 0, 'comp', 1);
    add(g, 1.25, 0.08, 1.25, 0, 0.2, 0, 'comp', 1);

    g = grp('ram', 1.5, -1, 0.6, 1.2, 'ram');
    add(g, 1.5, 0.06, 0.32, 0, 0, 0, 'comp', 1);
    add(g, 1.5, 0.06, 0.32, 0, 0, 0.42, 'comp', 1);

    g = grp('storage', -1.7, 1.1, 0.6, 1.8, 'storage');
    add(g, 1.3, 0.05, 0.38, 0, 0, 0, 'comp', 1);
    add(g, 0.4, 0.07, 0.28, -0.3, 0.05, 0, 'comp', 1);

    g = grp('network', 0.7, 1, 0.6, 2.1, 'network');
    add(g, 0.7, 0.04, 0.5, 0, 0, 0, 'comp', 1);
    add(g, 0.04, 0.9, 0.04, 0.3, 0.45, -0.1, 'comp', 1);

    g = grp('fan', 2, 0.6, 0.6, 1, null);
    const fan = add(g, 0, 0, 0, 0, 0, 0, 'comp', 0.8, new THREE.CylinderGeometry(0.55, 0.55, 0.08, 20));

    g = grp('deck', 0, 0, 0.9, 3.4, null);
    add(g, 6, 0.1, 4, 0, 0, 0, 'shell', 0.16);
    add(g, 1.8, 0.03, 1, 0, 0.07, 1.2, 'comp', 0.8);

    const km = new THREE.MeshStandardMaterial({ roughness: 0.5, metalness: 0.3, transparent: true, opacity: 0.9 });
    const ik = new THREE.InstancedMesh(new THREE.BoxGeometry(0.32, 0.05, 0.3), km, 70);
    const mt = new THREE.Matrix4();
    for (let r = 0; r < 5; r++) {
      for (let c = 0; c < 14; c++) {
        mt.setPosition((c - 6.5) * 0.4, 0.08, -1.4 + r * 0.36);
        ik.setMatrixAt(r * 14 + c, mt);
      }
    }
    g.add(ik);

    g = grp('screen', 0, -2, 0.1, 0.1, null, -3.4);
    g.rotation.x = -0.3;
    add(g, 6, 3.7, 0.1, 0, 1.85, 0, 'shell', 0.55);

    // Screen dynamic canvas texture
    const sc = document.createElement('canvas');
    sc.width = 512;
    sc.height = 300;
    const sx = sc.getContext('2d');
    const stex = new THREE.CanvasTexture(sc);
    const glass = new THREE.Mesh(new THREE.PlaneGeometry(5.6, 3.3), new THREE.MeshBasicMaterial({ map: stex }));
    glass.position.set(0, 1.85, 0.06);
    g.add(glass);

    let stateOnline = isOnline;
    let currentHostTitle = hostName;

    function drawScreen() {
      if (!sx) return;
      const gr = sx.createLinearGradient(0, 0, 512, 300);
      gr.addColorStop(0, stateOnline ? '#12315a' : '#0d1226');
      gr.addColorStop(1, stateOnline ? '#2a1d66' : '#161a33');
      sx.fillStyle = gr;
      sx.fillRect(0, 0, 512, 300);

      sx.fillStyle = stateOnline ? '#6ee7d0' : '#ff7a90';
      sx.beginPath();
      sx.arc(256, 115, stateOnline ? 26 : 16, 0, Math.PI * 2);
      sx.fill();

      sx.textAlign = 'center';
      sx.fillStyle = '#e9edfb';
      sx.font = '300 36px "Segoe UI Variable Display", "Segoe UI", system-ui, sans-serif';
      sx.fillText(currentHostTitle, 256, 200);

      sx.fillStyle = '#98a2c3';
      sx.font = '20px "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif';
      sx.fillText(stateOnline ? 'Online' : 'Asleep or unreachable', 256, 238);
      stex.needsUpdate = true;
    }
    drawScreen();

    // Floor Ambient Grid (Isolated for Devices Twin)
    const NX = 70;
    const fp = new Float32Array(NX * NX * 3);
    for (let i = 0; i < NX; i++) {
      for (let j = 0; j < NX; j++) {
        const k = (i * NX + j) * 3;
        fp[k] = (i / (NX - 1) - 0.5) * 40;
        fp[k + 2] = (j / (NX - 1) - 0.5) * 40;
      }
    }
    const fg = new THREE.BufferGeometry();
    fg.setAttribute('position', new THREE.BufferAttribute(fp, 3));
    const fm = new THREE.PointsMaterial({ size: 0.06, transparent: true, opacity: 0.7, depthWrite: false });
    const floor = new THREE.Points(fg, fm);
    floor.position.y = -2.5;
    scene.add(floor);

    const rg = [5.6, 7.6].map((r, i) => {
      const m = new THREE.Mesh(
        new THREE.TorusGeometry(r, 0.015, 8, 220),
        new THREE.MeshBasicMaterial({ transparent: true, opacity: i ? 0.3 : 0.6, depthWrite: false })
      );
      m.rotation.x = Math.PI / 2;
      m.position.y = -2.45;
      scene.add(m);
      return m;
    });

    // Orbit & Raycast Interaction
    const rc = new THREE.Raycaster();
    const ptr = new THREE.Vector2();
    let moved = false;
    let drag = false;
    let dx0 = 0;
    let dy0 = 0;
    let dist = 0;
    let fit = 1;

    let selTarget: SubsystemKey | null = null;
    let hoverUi: SubsystemKey | null = null;
    let hoverCanvas: SubsystemKey | null = null;
    let exT = 0;
    let exv = 0;
    let az = 0.8;
    let el = 0.42;
    let rad = 14;
    let zoom = 1;

    const cur = new THREE.Color(PAL.dark.off);
    const vio = new THREE.Color(PAL.dark.vio);
    const AMB = new THREE.Color(PAL.dark.amb);
    let lastL: boolean | null = null;

    const setPtr = (e: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      ptr.set(((e.clientX - rect.left) / rect.width) * 2 - 1, -((e.clientY - rect.top) / rect.height) * 2 + 1);
    };

    const hit = (): SubsystemKey | null => {
      rc.setFromCamera(ptr, camera);
      const h = rc.intersectObjects(pick, false)[0];
      return h ? (h.object.userData.sel as SubsystemKey) : null;
    };

    const handlePointerDown = (e: PointerEvent) => {
      drag = true;
      dx0 = e.clientX;
      dy0 = e.clientY;
      dist = 0;
      canvas.setPointerCapture(e.pointerId);
    };

    const handlePointerMove = (e: PointerEvent) => {
      setPtr(e);
      moved = true;
      if (drag) {
        const dx = e.clientX - dx0;
        const dy = e.clientY - dy0;
        dist += Math.abs(dx) + Math.abs(dy);
        az -= dx * 0.006;
        el = Math.max(0.05, Math.min(1.4, el + dy * 0.005));
        dx0 = e.clientX;
        dy0 = e.clientY;
      }
    };

    const handlePointerUp = (e: PointerEvent) => {
      drag = false;
      if (dist < 6) {
        setPtr(e);
        const clicked = hit();
        setSelectedSubsystem(clicked);
      }
    };

    const handleWheel = (e: WheelEvent) => {
      e.preventDefault();
      zoom = Math.max(0.55, Math.min(1.5, zoom * (1 + e.deltaY * 0.001)));
    };

    canvas.addEventListener('pointerdown', handlePointerDown);
    canvas.addEventListener('pointermove', handlePointerMove);
    canvas.addEventListener('pointerup', handlePointerUp);
    canvas.addEventListener('wheel', handleWheel, { passive: false });

    function resize() {
      const rect = canvas.getBoundingClientRect();
      const w = rect.width || window.innerWidth;
      const h = rect.height || window.innerHeight;
      if (renderer) renderer.setSize(w, h, false);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      fit = camera.aspect < 0.8 ? 2.1 : camera.aspect < 1.4 ? 1.35 : 1;
    }
    window.addEventListener('resize', resize);
    resize();

    // Loop variables
    const PRE: Record<SubsystemKey, number> = { cpu: 6.5, ram: 6.5, storage: 6, network: 5.5 };
    const T = new THREE.Vector3(0, 0.9, 0);
    const Tg = new THREE.Vector3();
    let animId: number;
    let t = 0;
    let last = performance.now();
    let tipId: string | null = null;

    function frame(nowTs: number) {
      const dt = Math.min((nowTs - last) / 1000, 0.05);
      last = nowTs;
      t += dt;

      const L = document.documentElement.dataset.theme === 'light';
      const P = PAL[L ? 'light' : 'dark'];
      const themeKey = L ? 'light' : 'dark';

      cur.lerp(new THREE.Color(P[stateOnline ? 'on' : 'off']), 0.06);
      vio.lerp(new THREE.Color(P.vio), 0.06);
      AMB.set(P.amb);

      if (L !== lastL) {
        lastL = L;
        [fm, ...rg.map((r) => r.material as THREE.Material)].forEach((m) => {
          m.blending = L ? THREE.NormalBlending : THREE.AdditiveBlending;
          m.needsUpdate = true;
        });
        fm.size = L ? 0.08 : 0.06;
        amb.intensity = L ? 0.95 : 0.55;
      }

      p1.color.copy(vio);
      p2.color.copy(cur);
      fm.color.copy(vio);
      (rg[0].material as THREE.MeshBasicMaterial).color.copy(cur);
      (rg[1].material as THREE.MeshBasicMaterial).color.copy(vio);

      // Lerp explode transition
      exv += (exT - exv) * 0.05;
      const k = exv * exv * (3 - 2 * exv);
      for (const id in groups) {
        const q = groups[id];
        q.position.lerpVectors(q.userData.p0, q.userData.p1, k);
      }

      if (stateOnline && fan) {
        fan.rotation.y += dt * 7;
      }

      if (moved && !drag) {
        const h = hit();
        hoverCanvas = h;
        canvas.style.cursor = h ? 'pointer' : 'grab';
        moved = false;
      }

      const hv = hoverUi || hoverCanvas;

      meshes.forEach((o) => {
        const hot = o.sel && (o.sel === hv || o.sel === selTarget);
        o.h += ((hot ? 1 : 0) - o.h) * 0.15;
        const dim = selTarget && o.sel && o.sel !== selTarget ? 0.3 : 1;
        o.d += (dim - o.d) * 0.12;

        const mm = o.m.material as THREE.MeshStandardMaterial;
        const ec = o.sel === 'ram' ? AMB : cur;
        mm.color.copy(FC[themeKey][o.kind]);
        const ei = o.sel
          ? 0.1 + o.h * 0.8 + (o.sel === 'ram' ? 0.22 : 0) + (o.sel === 'cpu' && stateOnline ? 0.15 + 0.15 * Math.sin(t * 4) : 0)
          : 0;
        mm.emissive.copy(ec).multiplyScalar(ei);
        mm.opacity = o.op * o.d;
        (o.e.material as THREE.LineBasicMaterial).color.copy(o.sel ? ec : vio);
        (o.e.material as THREE.LineBasicMaterial).opacity = (o.sel ? 0.5 + o.h * 0.5 : 0.3) * o.d;
      });

      km.color.copy(FC[themeKey].comp);

      // Floor wave
      const a = fg.attributes.position.array as Float32Array;
      for (let i = 0; i < NX * NX; i++) {
        const x = a[i * 3];
        const z = a[i * 3 + 2];
        a[i * 3 + 1] = Math.sin(x * 0.4 + t * 0.5) * Math.cos(z * 0.4 - t * 0.4) * (stateOnline ? 0.45 : 0.2);
      }
      fg.attributes.position.needsUpdate = true;

      // Gentle auto-rotation when idle
      if (!drag && !selTarget) {
        az += dt * 0.07;
      }

      if (selTarget && groups[selTarget]) {
        Tg.copy(groups[selTarget].position);
        Tg.y += 0.3;
      } else {
        Tg.set(0, 0.9 + k * 0.6, 0);
      }

      T.lerp(Tg, 0.07);
      rad += ((selTarget ? PRE[selTarget] : 13.5) * zoom * fit - rad) * 0.06;

      camera.position.set(
        T.x + rad * Math.cos(el) * Math.sin(az),
        T.y + rad * Math.sin(el),
        T.z + rad * Math.cos(el) * Math.cos(az)
      );
      camera.lookAt(T);

      // 3D-to-2D Tooltip tracking
      const tip = tipRef.current;
      if (tip) {
        if (hv && groups[hv]) {
          if (tipId !== hv) {
            tipId = hv;
            const meta = subsystemsData[hv];
            if (meta) {
              tip.textContent = `${meta.n}, ${meta.v}${meta.u}`;
            }
          }
          const v = groups[hv].position.clone();
          v.y += 0.5;
          v.project(camera);
          const rect = canvas.getBoundingClientRect();
          tip.style.display = 'block';
          tip.style.transform = `translate(${rect.left + (v.x * 0.5 + 0.5) * rect.width}px, ${rect.top + (-v.y * 0.5 + 0.5) * rect.height}px) translate(-50%, -150%)`;
        } else {
          tip.style.display = 'none';
          tipId = null;
        }
      }

      if (renderer) renderer.render(scene, camera);
      animId = requestAnimationFrame(frame);
    }
    animId = requestAnimationFrame(frame);

    // Provide methods via loopRef
    loopRef.current = {
      setExploded: (v: boolean) => {
        exT = v ? 1 : 0;
      },
      setSelected: (id: SubsystemKey | null) => {
        selTarget = id;
      },
      setHovered: (id: SubsystemKey | null) => {
        hoverUi = id;
      },
      resetCamera: () => {
        az = 0.8;
        el = 0.42;
        zoom = 1;
        selTarget = null;
        exT = 0;
      },
      updateStatus: (online: boolean, host: string) => {
        stateOnline = online;
        currentHostTitle = host;
        drawScreen();
      },
    };

    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener('resize', resize);
      canvas.removeEventListener('pointerdown', handlePointerDown);
      canvas.removeEventListener('pointermove', handlePointerMove);
      canvas.removeEventListener('pointerup', handlePointerUp);
      canvas.removeEventListener('wheel', handleWheel);
      if (renderer) {
        renderer.dispose();
      }
      scene.clear();
      loopRef.current = null;
    };
  }, [theme, subsystemsData, isOnline, hostName]);

  // Generate SVG Sparkline for Subsystem Inspector
  const renderSparkline = (id: SubsystemKey) => {
    const v = typeof subsystemsData[id].v === 'number' ? (subsystemsData[id].v as number) : 20;
    const k = SEED[id];
    const n = 32;
    const pts: number[] = [];
    let mx = 0;
    for (let i = 0; i < n; i++) {
      const y = v * (1 + 0.25 * Math.sin(i * 0.55 + k) + 0.12 * Math.sin(i * 1.7 + k * 2));
      pts.push(y);
      mx = Math.max(mx, y);
    }
    const P = pts
      .map((y, i) => `${((i / (n - 1)) * 260).toFixed(1)},${(70 - (y / (mx * 1.15 || 1)) * 64).toFixed(1)}`)
      .join(' ');

    return (
      <svg viewBox="0 0 260 74" className="w-full h-[74px] mt-4 text-[var(--sig)] block" preserveAspectRatio="none">
        <defs>
          <linearGradient id={`gg-${id}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor="currentColor" stopOpacity="0.35" />
            <stop offset="1" stopColor="currentColor" stopOpacity="0" />
          </linearGradient>
        </defs>
        <polygon points={`0,74 ${P} 260,74`} fill={`url(#gg-${id})`} />
        <polyline points={P} fill="none" stroke="currentColor" strokeWidth="2" vectorEffect="non-scaling-stroke" />
      </svg>
    );
  };

  const selectedData = selectedSubsystem ? subsystemsData[selectedSubsystem] : null;

  return (
    <div className="relative w-full min-h-[calc(100vh-84px)] lg:h-[calc(100vh-84px)] overflow-hidden select-none">
      {/* Background 3D Digital Twin Canvas */}
      <canvas
        ref={canvasRef}
        className="absolute inset-0 w-full h-full cursor-grab active:cursor-grabbing z-0"
        aria-label="Interactive 3D model of laptop hardware. Click parts or use the bottom dock to inspect."
      />

      {/* Floating 3D Hover Tooltip */}
      <div
        ref={tipRef}
        style={{ display: 'none' }}
        className="fixed z-30 pointer-events-none px-3 py-1.5 rounded-full text-xs font-medium border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] backdrop-blur-md shadow-lg"
      />

      {/* Left Identity and Controls */}
      {/* Below lg the overlays stack in normal flow over the model; side by side they collided on phones and tablets. */}
      <div className="relative lg:absolute px-4 pt-6 lg:p-0 lg:left-10 lg:top-6 z-10 w-full lg:max-w-[390px] flex flex-col items-start gap-4 pointer-events-auto">
        <div className="inline-flex items-center gap-2.5 text-sm font-medium text-[var(--tx)] bg-[var(--gl)]/70 px-3 py-1 rounded-full border border-[var(--ln)] backdrop-blur-md">
          <span
            className={`w-2 h-2 rounded-full ${
              isOnline ? 'bg-[var(--sig)] shadow-[0_0_8px_var(--sig)]' : 'bg-[var(--rest)]'
            }`}
          />
          <span>{isOnline ? (latestTelemetry?.interval_s ? `Online, a reading every ${cadence}` : 'Online') : 'Offline (last recorded)'}</span>
        </div>

        <h1 className="text-3xl md:text-5xl font-light tracking-tight text-[var(--tx)] sora">
          {hostName}
        </h1>

        <p className="text-sm text-[var(--mu)] leading-relaxed max-w-[36ch]">
          A 3D twin of this laptop. Pull it apart to see where the load sits. The model updates live
          from agent telemetry.
        </p>

        <div className="flex items-center gap-2.5">
          <button
            onClick={handleToggleExplode}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-full text-sm font-medium border border-[var(--ln)] transition-all cursor-pointer backdrop-blur-md ${
              isExploded
                ? 'bg-[var(--tx)] text-[var(--bg)]'
                : 'bg-[var(--gl)] text-[var(--tx)] hover:-translate-y-0.5'
            }`}
          >
            <Layers className="w-4 h-4" />
            <span>{isExploded ? 'Put back together' : 'Explode view'}</span>
          </button>

          <button
            onClick={handleReset}
            className="inline-flex items-center justify-center w-9 h-9 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] hover:-translate-y-0.5 transition-all cursor-pointer backdrop-blur-md"
            title="Reset camera and view"
          >
            <RotateCcw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Bottom Hint */}
      <div className="hidden lg:block absolute left-10 bottom-8 z-10 text-xs text-[var(--mu)] max-w-[200px] pointer-events-none">
        Drag to turn. Scroll to zoom. Click a part or use dock to inspect.
      </div>

      {/* Bottom Subsystem Dock */}
      <div className="absolute left-1/2 -translate-x-1/2 bottom-6 z-10 flex items-center gap-1 p-1 rounded-full border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-xl shadow-lg max-w-[calc(100%-32px)] overflow-x-auto">
        <button
          onClick={() => setSelectedSubsystem(null)}
          className={`px-4 py-1.5 rounded-full text-xs font-medium transition-colors border-none cursor-pointer whitespace-nowrap ${
            selectedSubsystem === null
              ? 'bg-[var(--tx)] text-[var(--bg)]'
              : 'text-[var(--mu)] bg-transparent hover:text-[var(--tx)]'
          }`}
        >
          Overview
        </button>
        {ORDER.map((id) => (
          <button
            key={id}
            onClick={() => setSelectedSubsystem(id)}
            onMouseEnter={() => setHoveredSubsystem(id)}
            onMouseLeave={() => setHoveredSubsystem(null)}
            className={`px-4 py-1.5 rounded-full text-xs font-medium transition-colors border-none cursor-pointer whitespace-nowrap ${
              selectedSubsystem === id
                ? 'bg-[var(--tx)] text-[var(--bg)]'
                : 'text-[var(--mu)] bg-transparent hover:text-[var(--tx)]'
            }`}
          >
            {subsystemsData[id].n}
          </button>
        ))}
      </div>

      {/* Room to see (and drag) the model between the two blocks on small screens */}
      <div className="h-[34vh] lg:hidden" aria-hidden="true" />

      {/* Right Glass Inspector Panel */}
      <aside className="relative lg:absolute mx-4 mb-24 lg:m-0 lg:right-10 lg:top-6 lg:bottom-6 z-10 lg:w-full lg:max-w-[340px] lg:overflow-y-auto p-6 md:p-7 rounded-3xl border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-2xl shadow-xl flex flex-col justify-between">
        {!selectedData ? (
          <div>
            <h2 className="text-2xl font-normal tracking-tight text-[var(--tx)] sora">
              Subsystems
            </h2>
            <p className="text-xs text-[var(--mu)] mt-1.5">
              {isOnline ? (latestTelemetry?.interval_s ? `Live, a reading every ${cadence}` : 'Live') : 'Last recorded telemetry'}. Pick a part to see details.
            </p>

            <div className="mt-5 border-b border-[var(--ln)]">
              {ORDER.map((id) => {
                const item = subsystemsData[id];
                return (
                  <button
                    key={id}
                    onClick={() => setSelectedSubsystem(id)}
                    onMouseEnter={() => setHoveredSubsystem(id)}
                    onMouseLeave={() => setHoveredSubsystem(null)}
                    className="w-full text-left py-4 border-t border-[var(--ln)] bg-transparent border-x-0 border-b-0 cursor-pointer group transition-all hover:pl-2.5 flex flex-col gap-2"
                  >
                    <div className="flex items-center justify-between">
                      <div>
                        <b className="block text-base font-normal text-[var(--tx)] sora">
                          {item.n}
                        </b>
                        <span className="text-xs text-[var(--mu)]">{item.sub}</span>
                      </div>
                      <strong className="text-xl font-light text-[var(--tx)] sora">
                        {item.v}
                        <small className="text-xs text-[var(--mu)] font-normal ml-0.5">{item.u}</small>
                      </strong>
                    </div>

                    <div className="w-full h-1 bg-[var(--ln)] rounded-full overflow-hidden">
                      <div
                        className={`h-full rounded-full transition-all duration-500 ${
                          item.w ? 'bg-[var(--amb)]' : 'bg-[var(--sig)]'
                        }`}
                        style={{ width: `${item.p}%` }}
                      />
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        ) : (
          <div>
            <button
              onClick={() => setSelectedSubsystem(null)}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--mu)] hover:text-[var(--tx)] cursor-pointer mb-4 bg-transparent border-none p-0 transition-colors"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
              <span>All parts</span>
            </button>

            <h2 className="text-2xl font-normal tracking-tight text-[var(--tx)] sora">
              {selectedData.n}
            </h2>

            <div className="text-6xl font-light tracking-tight text-[var(--tx)] sora my-3 tabular-nums">
              {selectedData.v}
              <small className="text-lg text-[var(--mu)] ml-1">{selectedData.u.trim()}</small>
            </div>

            <div className="flex items-center gap-2.5 text-xs text-[var(--tx)] my-2">
              <span
                className={`w-2 h-2 rounded-full flex-none ${
                  selectedData.w ? 'bg-[var(--amb)]' : 'bg-[var(--sig)]'
                }`}
              />
              <span>{selectedData.m}</span>
            </div>

            {renderSparkline(selectedData.id)}
            <p className="text-[11px] text-[var(--mu)] mt-1">
              Sample telemetry trend. Updated on live cadence.
            </p>

            <dl className="mt-4 border-t border-[var(--ln)]">
              {selectedData.f.map(([k, v]) => (
                <div key={k} className="flex justify-between py-2.5 border-b border-[var(--ln)] text-xs">
                  <dt className="text-[var(--mu)]">{k}</dt>
                  <dd className="font-medium text-[var(--tx)]">{v}</dd>
                </div>
              ))}
            </dl>

            <div className="mt-4 pt-2 flex flex-col gap-1 border-t border-[var(--ln)]">
              {onNavigate && (
                <>
                  <button
                    onClick={() => onNavigate('metrics')}
                    className="flex items-center justify-between py-2 text-xs font-medium text-[var(--tx)] hover:pl-2 transition-all bg-transparent border-none cursor-pointer"
                  >
                    <span>Open in Metrics</span>
                    <ArrowRight className="w-3.5 h-3.5 text-[var(--mu)]" />
                  </button>
                  <button
                    onClick={() => onNavigate('alerts')}
                    className="flex items-center justify-between py-2 text-xs font-medium text-[var(--tx)] hover:pl-2 transition-all bg-transparent border-none cursor-pointer"
                  >
                    <span>See alerts</span>
                    <ExternalLink className="w-3.5 h-3.5 text-[var(--mu)]" />
                  </button>
                </>
              )}
            </div>
          </div>
        )}
      </aside>
    </div>
  );
};
