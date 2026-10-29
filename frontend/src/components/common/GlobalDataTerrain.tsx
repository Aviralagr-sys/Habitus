import React, { useEffect, useRef } from 'react';
import * as THREE from 'three';
import {
  createStandardRenderer,
  getActiveThemeColors,
  isLightTheme,
  prefersReducedMotion,
  disposeScene,
} from '../../utils/threeHelper';
import { useTheme } from '../../hooks/useTheme';
import { useTelemetry } from '../../hooks/useTelemetry';

interface GlobalDataTerrainProps {
  dimmed?: boolean;
  showCore?: boolean;
}

export const GlobalDataTerrain: React.FC<GlobalDataTerrainProps> = ({ dimmed = false, showCore = true }) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const { theme } = useTheme();
  const { latestTelemetry, devices, selectedDevice } = useTelemetry();

  // Determine online/offline status
  const activeDevice = devices.find((d) => d.device_id === selectedDevice) || devices[0];
  const isOnline =
    latestTelemetry?.status === 'online' ||
    (activeDevice?.last_sample && Date.now() - new Date(activeDevice.last_sample).getTime() < 120000);

  const statusState = isOnline ? 'on' : 'off';

  useEffect(() => {
    // Reflect state on document body
    document.body.dataset.state = statusState;
  }, [statusState]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const renderer = createStandardRenderer(canvas);
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(50, 1, 0.1, 100);

    // 1. Data Terrain Grid (NX=100, NZ=60)
    const NX = 100;
    const NZ = 60;
    const pos = new Float32Array(NX * NZ * 3);
    for (let i = 0; i < NX; i++) {
      for (let j = 0; j < NZ; j++) {
        const k = (i * NZ + j) * 3;
        pos[k] = (i / (NX - 1) - 0.5) * 36;
        pos[k + 1] = 0;
        pos[k + 2] = 2 - j * 0.5;
      }
    }
    const terrainGeo = new THREE.BufferGeometry();
    terrainGeo.setAttribute('position', new THREE.BufferAttribute(pos, 3));
    const terrainMat = new THREE.PointsMaterial({
      size: 0.055,
      transparent: true,
      opacity: 0.8,
      depthWrite: false,
    });
    const terrain = new THREE.Points(terrainGeo, terrainMat);
    terrain.position.y = -3.2;
    scene.add(terrain);

    // 2. Holographic Telemetry Core
    const core = new THREE.Group();
    core.visible = showCore;
    scene.add(core);

    const baseMat = () =>
      new THREE.MeshBasicMaterial({
        transparent: true,
        opacity: 0.6,
      });

    const wireframeMat = Object.assign(baseMat(), { wireframe: true });
    const wire = new THREE.Mesh(new THREE.IcosahedronGeometry(1.5, 1), wireframeMat);

    const orbMat = Object.assign(baseMat(), { opacity: 0.95 });
    const orb = new THREE.Mesh(new THREE.SphereGeometry(0.55, 32, 32), orbMat);

    const ringMats = [baseMat(), baseMat()];
    const rings = [2.3, 3.0].map((r, i) => {
      const ringMesh = new THREE.Mesh(
        new THREE.TorusGeometry(r, 0.014, 8, 180),
        ringMats[i]
      );
      ringMesh.rotation.set(1.2 + i * 0.9, i * 0.7, 0);
      core.add(ringMesh);
      return ringMesh;
    });

    // 3. Ambient Halo Particles
    const haloPos = new Float32Array(600 * 3);
    for (let i = 0; i < 600; i++) {
      const r = 2.8 + Math.random() * 2.6;
      const a = Math.random() * 6.283;
      const b = Math.acos(2 * Math.random() - 1);
      haloPos[i * 3] = r * Math.sin(b) * Math.cos(a);
      haloPos[i * 3 + 1] = r * Math.cos(b);
      haloPos[i * 3 + 2] = r * Math.sin(b) * Math.sin(a);
    }
    const haloGeo = new THREE.BufferGeometry();
    haloGeo.setAttribute('position', new THREE.BufferAttribute(haloPos, 3));
    const haloMat = new THREE.PointsMaterial({
      size: 0.045,
      transparent: true,
      opacity: 0.7,
      depthWrite: false,
    });
    const halo = new THREE.Points(haloGeo, haloMat);
    core.add(wire, orb, halo);

    const allMaterials = [
      terrainMat,
      wire.material as THREE.Material,
      orb.material as THREE.Material,
      rings[0].material as THREE.Material,
      rings[1].material as THREE.Material,
      halo.material as THREE.Material,
    ];

    let baseScale = 1;
    const handleResize = () => {
      const w = window.innerWidth;
      const h = window.innerHeight;
      const wide = w > 900;
      renderer.setSize(w, h, false);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      core.position.set(wide ? 3.8 : 0, wide ? 0.7 : 2.4, 0);
      baseScale = wide ? 1 : 0.7;
    };

    handleResize();
    window.addEventListener('resize', handleResize);

    // Animation variables
    let animationId: number;
    let t = 0;
    let lastTime = performance.now();
    let mouseX = 0;
    let mouseY = 0;
    let scrollY = window.scrollY;
    let amp = 0;
    let boot = 0;
    let lastLightState: boolean | null = null;

    const curColor = new THREE.Color(isOnline ? '#6ee7d0' : '#ff7a90');
    const vioColor = new THREE.Color('#8b7cff');

    const handlePointerMove = (e: PointerEvent) => {
      mouseX = e.clientX / window.innerWidth - 0.5;
      mouseY = e.clientY / window.innerHeight - 0.5;
    };
    const handleScroll = () => {
      scrollY = window.scrollY;
    };

    window.addEventListener('pointermove', handlePointerMove);
    window.addEventListener('scroll', handleScroll, { passive: true });

    const isRM = prefersReducedMotion();

    const animate = (now: number) => {
      if (document.hidden) {
        animationId = requestAnimationFrame(animate);
        return;
      }

      const dt = Math.min((now - lastTime) / 1000, 0.05);
      lastTime = now;
      if (!isRM) t += dt;

      const light = isLightTheme();
      const themeColors = getActiveThemeColors(statusState === 'on' ? 'online' : 'offline');

      curColor.lerp(new THREE.Color(statusState === 'on' ? themeColors.sig : themeColors.rest), 0.06);
      vioColor.lerp(new THREE.Color(themeColors.vio), 0.06);

      if (light !== lastLightState) {
        lastLightState = light;
        allMaterials.forEach((m) => {
          m.blending = light ? THREE.NormalBlending : THREE.AdditiveBlending;
          m.needsUpdate = true;
        });
        terrainMat.size = light ? 0.07 : 0.055;
      }

      boot = Math.min(1, boot + (isRM ? 1 : dt * 0.4));
      const easeBoot = 1 - Math.pow(1 - boot, 3);
      amp += ((statusState === 'on' ? 1.2 : 0.4) * easeBoot - amp) * 0.04;

      // Update terrain positions
      const pArr = terrainGeo.attributes.position.array as Float32Array;
      for (let i = 0; i < NX; i++) {
        for (let j = 0; j < NZ; j++) {
          const k = (i * NZ + j) * 3;
          const x = pArr[k];
          const z = pArr[k + 2];
          pArr[k + 1] =
            (Math.sin(x * 0.35 + t * 0.5) +
              Math.cos(z * 0.4 - t * 0.4) +
              Math.sin((x + z) * 0.2 + t * 0.3)) *
            0.5 *
            amp *
            (1 + (2 - z) * 0.04);
        }
      }
      terrainGeo.attributes.position.needsUpdate = true;

      terrainMat.color.copy(vioColor);
      (wire.material as THREE.MeshBasicMaterial).color.copy(curColor);
      (orb.material as THREE.MeshBasicMaterial).color.copy(curColor);
      (rings[0].material as THREE.MeshBasicMaterial).color.copy(curColor);
      (rings[1].material as THREE.MeshBasicMaterial).color.copy(vioColor);
      haloMat.color.copy(curColor);

      core.rotation.y = t * 0.15 + mouseX * 0.7;
      core.rotation.x = mouseY * 0.35;
      wire.rotation.y = -t * 0.25;
      rings[0].rotation.z = t * 0.3;
      rings[1].rotation.z = -t * 0.22;
      core.scale.setScalar(baseScale * (0.7 + 0.3 * easeBoot));

      orb.scale.setScalar(statusState === 'on' ? 1 + Math.sin(t * 3) * 0.07 : 1 + Math.sin(t) * 0.03);

      camera.position.set(mouseX * 1.2, 1.2 - scrollY * 0.0018, 9);
      camera.lookAt(0, -0.6, 0);

      // Parallax and opacity fading
      const targetOpacity = dimmed ? 0.25 : Math.max(0.3, 1 - (scrollY / window.innerHeight) * 0.7);
      canvas.style.opacity = targetOpacity.toString();

      renderer.render(scene, camera);
      animationId = requestAnimationFrame(animate);
    };

    animationId = requestAnimationFrame(animate);

    return () => {
      cancelAnimationFrame(animationId);
      window.removeEventListener('resize', handleResize);
      window.removeEventListener('pointermove', handlePointerMove);
      window.removeEventListener('scroll', handleScroll);
      disposeScene(scene);
      renderer.dispose();
    };
  }, [theme, statusState, dimmed]);

  return (
    <canvas
      ref={canvasRef}
      id="bg"
      aria-hidden="true"
      className="fixed inset-0 w-full h-full pointer-events-none z-0 transition-opacity duration-500"
    />
  );
};
