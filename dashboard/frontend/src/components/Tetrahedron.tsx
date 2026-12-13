import { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';

type Props = { size?: 'small' | 'hero'; className?: string };

function mountTessellation(element: HTMLDivElement, renderer: THREE.WebGLRenderer, reduced: boolean) {
  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(35, 1, 0.1, 20);
  camera.position.set(0, 0, 2.65);
  const columns = 11, rows = 9, vertexCount = columns * rows, unit = 1 / 150;
  const restingX = new Float32Array(vertexCount), restingY = new Float32Array(vertexCount), restingZ = new Float32Array(vertexCount);
  const edgeFade = new Float32Array(vertexCount), position = new Float32Array(vertexCount * 3);
  let seed = 0x51a7e;
  const random = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };
  const vertexIndex = (i: number, j: number) => j * columns + i;
  for (let j = 0; j < rows; j++) {
    for (let i = 0; i < columns; i++) {
      const index = vertexIndex(i, j);
      const x = i * 25 - 131 + (j % 2) * 12.5 + (random() - 0.5) * 8;
      const y = j * 22 - 88 + (random() - 0.5) * 6;
      restingX[index] = x; restingY[index] = y;
      restingZ[index] = (random() - 0.5) * 18 + Math.sin(i * 0.63 + j * 0.81) * 4;
      edgeFade[index] = Math.max(0, 1 - Math.pow(Math.hypot(x / 155, y / 113), 3));
      position[index * 3] = x * 0.89 * unit;
      position[index * 3 + 1] = y * 0.92 * unit;
      position[index * 3 + 2] = restingZ[index] * unit;
    }
  }
  const faceIndices: number[] = [];
  const edgeSet = new Set<string>();
  for (let j = 0; j < rows - 1; j++) {
    for (let i = 0; i < columns - 1; i++) {
      const a = vertexIndex(i, j), b = vertexIndex(i + 1, j);
      const c = vertexIndex(i, j + 1), d = vertexIndex(i + 1, j + 1);
      const flipDiagonal = random() < 0.5;
      if (flipDiagonal) faceIndices.push(a, b, c, b, d, c);
      else faceIndices.push(a, b, d, a, d, c);
      const edges = [[a, b], [a, c], [b, d], [c, d], flipDiagonal ? [b, c] : [a, d]];
      for (const [from, to] of edges) edgeSet.add(from < to ? `${from}:${to}` : `${to}:${from}`);
    }
  }
  const edgeIndices: number[] = [];
  for (const edge of edgeSet) { const split = edge.indexOf(':'); edgeIndices.push(Number(edge.slice(0, split)), Number(edge.slice(split + 1))); }
  const positionAttribute = new THREE.BufferAttribute(position, 3).setUsage(THREE.DynamicDrawUsage);
  const fadeAttribute = new THREE.BufferAttribute(edgeFade, 1);
  const surface = new THREE.BufferGeometry();
  surface.setAttribute('position', positionAttribute); surface.setAttribute('edgeFade', fadeAttribute); surface.setIndex(faceIndices);
  const faceMaterial = new THREE.ShaderMaterial({
    uniforms: {uColor: {value: new THREE.Color('#9ead7c')}, uOpacity: {value: 0.085}},
    vertexShader: 'attribute float edgeFade; varying float vFade; varying float vDepth; void main(){vFade=edgeFade;vDepth=position.z;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.0);}',
    fragmentShader: 'uniform vec3 uColor; uniform float uOpacity; varying float vFade; varying float vDepth; void main(){float shade=clamp(0.9+vDepth*0.2,0.78,1.0);gl_FragColor=vec4(uColor*shade,uOpacity*vFade);\n#include <colorspace_fragment>\n}',
    transparent: true, depthWrite: false, side: THREE.DoubleSide, toneMapped: false,
  });
  const mesh = new THREE.Mesh(surface, faceMaterial); scene.add(mesh);
  const edgeGeometry = new THREE.BufferGeometry();
  edgeGeometry.setAttribute('position', positionAttribute); edgeGeometry.setAttribute('edgeFade', fadeAttribute); edgeGeometry.setIndex(edgeIndices);
  const edgeMaterial = new THREE.ShaderMaterial({
    uniforms: {uColor: {value: new THREE.Color('#c2cfa4')}, uOpacity: {value: 0.42}},
    vertexShader: 'attribute float edgeFade; varying float vFade; void main(){vFade=edgeFade;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.0);}',
    fragmentShader: 'uniform vec3 uColor; uniform float uOpacity; varying float vFade; void main(){gl_FragColor=vec4(uColor,uOpacity*vFade);\n#include <colorspace_fragment>\n}',
    transparent: true, depthWrite: false, toneMapped: false,
  });
  const lines = new THREE.LineSegments(edgeGeometry, edgeMaterial); lines.renderOrder = 1; scene.add(lines);
  const displayed = new Float32Array(position);
  let sx = 150, sy = 117, targetX = 150, targetY = 117, strength = 0, pointerActive = false;
  const updateSurface = (time: number, dt: number) => {
    const pointerEase = reduced ? 1 : 1 - Math.pow(0.93, dt * 60);
    const strengthEase = reduced ? 1 : 1 - Math.pow(0.94, dt * 60);
    sx += (targetX - sx) * pointerEase; sy += (targetY - sy) * pointerEase;
    strength += ((pointerActive ? 1 : 0) - strength) * strengthEase;
    const ease = reduced ? 1 : 1 - Math.exp(-dt * 10);
    for (let i = 0; i < vertexCount; i++) {
      const x = restingX[i], y = restingY[i];
      const dx = x + 150 - sx, dy = y + 117 - sy;
      const dist = Math.hypot(dx, dy);
      const influence = Math.exp(-dist * dist / 3800) * strength;
      const idleWave = reduced ? 0 : 13 * Math.sin(x * 0.035 + y * 0.03 + time * 0.8);
      const mouseWave = influence * 32 * Math.cos(dist * 0.08 - time * 2);
      const z = restingZ[i] + idleWave + mouseWave;
      const displacedX = x * 0.89 + z * 0.32 + dx * influence * 0.14;
      const displacedY = y * 0.92 - z * 0.55 + dy * influence * 0.14;
      const at = i * 3;
      displayed[at] += (displacedX * unit - displayed[at]) * ease;
      displayed[at + 1] += (displacedY * unit - displayed[at + 1]) * ease;
      displayed[at + 2] += (z * unit - displayed[at + 2]) * ease;
      position[at] = displayed[at];
      position[at + 1] = displayed[at + 1];
      position[at + 2] = displayed[at + 2];
    }
    positionAttribute.needsUpdate = true; surface.computeVertexNormals();
    pointerSurface.dataset.positionVersion = String(positionAttribute.version);
    pointerSurface.dataset.pointerStrength = strength.toFixed(3);
  };
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
  renderer.setClearColor(0x000000, 0); renderer.outputColorSpace = THREE.SRGBColorSpace;
  const pointerSurface = renderer.domElement;
  element.replaceChildren(pointerSurface); pointerSurface.setAttribute('aria-hidden', 'true'); pointerSurface.style.touchAction = 'pan-y'; pointerSurface.dataset.renderer = 'three-webgl';
  let visible = true, raf = 0, last = 0, start = 0;
  const renderOnce = () => renderer.render(scene, camera);
  const resize = new ResizeObserver(() => {
    const {width, height} = element.getBoundingClientRect(); if (!width || !height) return;
    renderer.setSize(width, height, false); camera.aspect = width / height; camera.updateProjectionMatrix();
    if (!document.hidden && visible) renderOnce();
  });
  resize.observe(element);
  const onPointer = (event: PointerEvent) => {
    const rect = pointerSurface.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    targetX = ((event.clientX - rect.left) / rect.width) * 300;
    targetY = ((event.clientY - rect.top) / rect.height) * 235;
    pointerActive = true;
    if (reduced) { updateSurface(0, 1 / 60); renderOnce(); }
  };
  const onLeave = () => { pointerActive = false; if (reduced) { updateSurface(0, 1 / 60); renderOnce(); } };
  pointerSurface.addEventListener('pointerenter', onPointer, {passive: true}); pointerSurface.addEventListener('pointermove', onPointer, {passive: true}); pointerSurface.addEventListener('pointerleave', onLeave); pointerSurface.addEventListener('pointercancel', onLeave);
  const tick = (now: number) => {
    raf = 0; if (document.hidden || !visible || reduced) return;
    if (!start) start = now;
    const dt = Math.min((now - (last || now)) / 1000, 0.05); last = now;
    updateSurface((now - start) / 1000, dt); pointerSurface.dataset.frame = String(Number(pointerSurface.dataset.frame || 0) + 1); renderOnce(); raf = requestAnimationFrame(tick);
  };
  const update = () => {
    if (document.hidden || !visible || reduced) { if (raf) cancelAnimationFrame(raf); raf = 0; if (reduced && visible && !document.hidden) renderOnce(); }
    else if (!raf) raf = requestAnimationFrame(tick);
  };
  const observer = new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; update(); }); observer.observe(element);
  document.addEventListener('visibilitychange', update); updateSurface(0, 1 / 60); renderOnce(); update();
  return () => {
    cancelAnimationFrame(raf); document.removeEventListener('visibilitychange', update);
    pointerSurface.removeEventListener('pointerenter', onPointer); pointerSurface.removeEventListener('pointermove', onPointer); pointerSurface.removeEventListener('pointerleave', onLeave); pointerSurface.removeEventListener('pointercancel', onLeave);
    observer.disconnect(); resize.disconnect(); surface.dispose(); edgeGeometry.dispose();
    faceMaterial.dispose(); edgeMaterial.dispose(); renderer.dispose(); element.replaceChildren();
  };
}

export function Tetrahedron({size = 'small', className = ''}: Props) {
  const host = useRef<HTMLDivElement>(null);
  const [fallback, setFallback] = useState(false);

  useEffect(() => {
    const element = host.current;
    if (!element) return;
    const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
    if (typeof WebGLRenderingContext === 'undefined' && typeof WebGL2RenderingContext === 'undefined') { setFallback(true); return; }
    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({alpha: true, antialias: true, powerPreference: 'low-power'});
    } catch { setFallback(true); return; }
    if (size === 'hero') return mountTessellation(element, renderer, reduced);
    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(34, 1, 0.1, 20);
    camera.position.set(0, 0, 4.4);
    const geometry = new THREE.TetrahedronGeometry(1.1, 0);
    const faces = new THREE.Mesh(geometry, new THREE.MeshBasicMaterial({color: '#c8d1ad', transparent: true, opacity: 0.045, side: THREE.DoubleSide}));
    scene.add(faces);
    const edgesGeometry = new THREE.EdgesGeometry(geometry);
    const edges = new THREE.LineSegments(edgesGeometry, new THREE.LineBasicMaterial({color: '#c8d1ad', transparent: true, opacity: 0.86}));
    scene.add(edges);
    const points = new THREE.Points(geometry, new THREE.PointsMaterial({color: '#dbe5ba', size: 0.045, sizeAttenuation: true}));
    scene.add(points);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setClearColor(0x000000, 0);
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    element.replaceChildren(renderer.domElement);
    const resize = new ResizeObserver(() => {
      const {width, height} = element.getBoundingClientRect();
      if (!width || !height) return;
      renderer.setSize(width, height, false);
      camera.aspect = width / height;
      camera.updateProjectionMatrix();
      if (!document.hidden && visible) renderer.render(scene, camera);
    });
    resize.observe(element);
    let visible = true;
    let raf = 0;
    const draw = () => {
      renderer.render(scene, camera);
    };
    const animate = () => {
      raf = 0;
      if (document.hidden || !visible || reduced) return;
      scene.rotation.y += 0.003; scene.rotation.x += 0.0012;
      draw();
      raf = requestAnimationFrame(animate);
    };
    const updateAnimation = () => {
      if (document.hidden || !visible || reduced) {
        if (raf) cancelAnimationFrame(raf);
        raf = 0;
        if (reduced && !document.hidden && visible) draw();
      } else if (!raf) raf = requestAnimationFrame(animate);
    };
    const observer = new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; updateAnimation(); });
    observer.observe(element);
    document.addEventListener('visibilitychange', updateAnimation);
    draw();
    updateAnimation();
    return () => {
      cancelAnimationFrame(raf);
      document.removeEventListener('visibilitychange', updateAnimation);
      observer.disconnect(); resize.disconnect();
      geometry.dispose(); edgesGeometry.dispose();
      (faces.material as THREE.Material).dispose(); (edges.material as THREE.Material).dispose(); (points.material as THREE.Material).dispose();
      renderer.dispose(); element.replaceChildren();
    };
  }, [size]);

  return <div ref={host} className={`tetra tetra--${size} ${className}`} aria-label={size === 'hero' ? 'Interactive connected tetrahedral tessellation' : 'Rotating wireframe tetrahedron'} role="img">
    {fallback && <img src="/tetrahedron.svg" alt="Confluence tetrahedron mark" />}
  </div>;
}
