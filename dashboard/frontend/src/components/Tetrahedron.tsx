import { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';

type Props = { size?: 'small' | 'hero'; className?: string };

type Tet = [THREE.Vector3, THREE.Vector3, THREE.Vector3, THREE.Vector3];

function mountTessellation(element: HTMLDivElement, renderer: THREE.WebGLRenderer, reduced: boolean) {
  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(36, 1, 0.1, 20);
  camera.position.set(0, 0, 4.6);
  const composition = new THREE.Group(); scene.add(composition);
  const initial: Tet = [
    new THREE.Vector3(1, 1, 1).normalize().multiplyScalar(1.25),
    new THREE.Vector3(-1, -1, 1).normalize().multiplyScalar(1.25),
    new THREE.Vector3(-1, 1, -1).normalize().multiplyScalar(1.25),
    new THREE.Vector3(1, -1, -1).normalize().multiplyScalar(1.25),
  ];
  const midpoint = (a: THREE.Vector3, b: THREE.Vector3) => a.clone().add(b).multiplyScalar(0.5);
  let cells: Tet[] = [initial];
  for (let depth = 0; depth < 2; depth++) {
    const next: Tet[] = [];
    for (const [a, b, c, d] of cells) {
      const ab = midpoint(a, b), ac = midpoint(a, c), ad = midpoint(a, d);
      const bc = midpoint(b, c), bd = midpoint(b, d), cd = midpoint(c, d);
      next.push([a, ab, ac, ad], [ab, b, bc, bd], [ac, bc, c, cd], [ad, bd, cd, d]);
      next.push([ab, ac, ad, cd], [ab, ac, bc, cd], [ab, ad, bd, cd], [ab, bc, bd, cd]);
    }
    cells = next;
  }
  const vertices: THREE.Vector3[] = [];
  const vertexIds = new Map<string, number>();
  const getId = (point: THREE.Vector3) => {
    const key = `${point.x.toFixed(5)},${point.y.toFixed(5)},${point.z.toFixed(5)}`;
    let id = vertexIds.get(key);
    if (id === undefined) { id = vertices.length; vertexIds.set(key, id); vertices.push(point.clone()); }
    return id;
  };
  const faces = new Map<string, {ids: [number, number, number]; count: number}>();
  const edges = new Map<string, [number, number]>();
  for (const cell of cells) {
    const ids = cell.map(getId);
    for (const [a, b] of [[0, 1], [0, 2], [0, 3], [1, 2], [1, 3], [2, 3]]) {
      const x = ids[a], y = ids[b], key = x < y ? `${x}:${y}` : `${y}:${x}`;
      if (!edges.has(key)) edges.set(key, x < y ? [x, y] : [y, x]);
    }
    for (const triple of [[0, 1, 2], [0, 1, 3], [0, 2, 3], [1, 2, 3]]) {
      const tri = triple.map(index => ids[index]).sort((x, y) => x - y) as [number, number, number];
      const key = tri.join(':'); const found = faces.get(key);
      if (found) found.count++; else faces.set(key, {ids: tri, count: 1});
    }
  }
  const surfaceIndices = Array.from(faces.values()).filter(face => face.count === 1).flatMap(face => face.ids);
  const position = new Float32Array(vertices.length * 3);
  vertices.forEach((v, i) => { position.set([v.x, v.y, v.z], i * 3); });
  const surface = new THREE.BufferGeometry();
  surface.setAttribute('position', new THREE.BufferAttribute(position.slice(), 3).setUsage(THREE.DynamicDrawUsage));
  surface.setIndex(surfaceIndices); surface.computeVertexNormals();
  const surfaceMaterial = new THREE.MeshBasicMaterial({color: '#c8d1ad', transparent: true, opacity: 0.16, side: THREE.DoubleSide, depthWrite: false});
  const mesh = new THREE.Mesh(surface, surfaceMaterial); composition.add(mesh);
  const edgeIds = Array.from(edges.values());
  const edgePositions = new Float32Array(edgeIds.length * 6);
  const edgeGeometry = new THREE.BufferGeometry();
  edgeGeometry.setAttribute('position', new THREE.BufferAttribute(edgePositions, 3).setUsage(THREE.DynamicDrawUsage));
  const edgeMaterial = new THREE.LineBasicMaterial({color: '#aab795', transparent: true, opacity: 0.62, depthWrite: false});
  const lines = new THREE.LineSegments(edgeGeometry, edgeMaterial); composition.add(lines);
  const pointsGeometry = new THREE.BufferGeometry();
  pointsGeometry.setAttribute('position', new THREE.BufferAttribute(position.slice(), 3).setUsage(THREE.DynamicDrawUsage));
  const pointsMaterial = new THREE.PointsMaterial({color: '#dbe5ba', size: 0.026, sizeAttenuation: true, transparent: true, opacity: 0.88});
  const points = new THREE.Points(pointsGeometry, pointsMaterial); composition.add(points);
  const facePositions = surface.getAttribute('position') as THREE.BufferAttribute;
  const pointPositions = pointsGeometry.getAttribute('position') as THREE.BufferAttribute;
  const edgeAttribute = edgeGeometry.getAttribute('position') as THREE.BufferAttribute;
  const current = vertices.map(v => v.clone());
  const velocity = new Float32Array(vertices.length * 3);
  const pointer = new THREE.Vector2(10, 10);
  const syncGeometry = (time: number, dt: number) => {
    const damping = Math.exp(-dt * 7.5);
    for (let i = 0; i < vertices.length; i++) {
      const base = vertices[i], at = i * 3;
      const dx = base.x - pointer.x, dy = base.y - pointer.y;
      const distance = Math.hypot(dx, dy);
      const influence = pointer.x > 5 ? 0 : Math.exp(-(distance * distance) / 0.34);
      const ripple = Math.sin(distance * 10 - time * 2.2) * influence * 0.055;
      const idle = reduced ? 0 : Math.sin(time * 0.7 + base.x * 3 + base.y * 2) * 0.008;
      const tx = base.x + dx * influence * 0.17;
      const ty = base.y + dy * influence * 0.17;
      const tz = base.z + influence * (0.12 + ripple) + idle;
      for (let axis = 0; axis < 3; axis++) {
        const target = axis === 0 ? tx : axis === 1 ? ty : tz;
        const error = target - current[i].getComponent(axis);
        velocity[at + axis] = (velocity[at + axis] + error * dt * 30) * damping;
        current[i].setComponent(axis, current[i].getComponent(axis) + velocity[at + axis] * dt);
      }
      pointPositions.setXYZ(i, current[i].x, current[i].y, current[i].z);
    }
    for (let i = 0; i < vertices.length; i++) {
      const v = current[i]; facePositions.setXYZ(i, v.x, v.y, v.z);
    }
    for (let i = 0; i < edgeIds.length; i++) {
      const [a, b] = edgeIds[i];
      const x = current[a], y = current[b]; edgeAttribute.setXYZ(i * 2, x.x, x.y, x.z); edgeAttribute.setXYZ(i * 2 + 1, y.x, y.y, y.z);
    }
    facePositions.needsUpdate = true; pointPositions.needsUpdate = true; edgeAttribute.needsUpdate = true;
    surface.computeVertexNormals();
  };
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.35));
  renderer.setClearColor(0x000000, 0); renderer.outputColorSpace = THREE.SRGBColorSpace;
  element.replaceChildren(renderer.domElement); renderer.domElement.setAttribute('aria-hidden', 'true'); renderer.domElement.style.touchAction = 'pan-y';
  let visible = true, raf = 0, last = 0, pointerActive = false;
  const renderOnce = () => renderer.render(scene, camera);
  const resize = new ResizeObserver(() => {
    const {width, height} = element.getBoundingClientRect(); if (!width || !height) return;
    renderer.setSize(width, height, false); camera.aspect = width / height; camera.updateProjectionMatrix();
    if (!document.hidden && visible) renderOnce();
  });
  resize.observe(element);
  const onPointer = (event: PointerEvent) => {
    const rect = element.getBoundingClientRect(); pointer.set(((event.clientX - rect.left) / rect.width * 2 - 1) * 1.75, (1 - (event.clientY - rect.top) / rect.height * 2) * 1.75);
    pointerActive = true; if (reduced) { syncGeometry(performance.now() / 1000, 0.08); renderOnce(); }
  };
  const onLeave = () => { pointerActive = false; pointer.set(10, 10); if (reduced) { syncGeometry(performance.now() / 1000, 0.08); renderOnce(); } };
  element.addEventListener('pointermove', onPointer, {passive: true}); element.addEventListener('pointerleave', onLeave);
  const tick = (now: number) => {
    raf = 0; if (document.hidden || !visible || reduced) return;
    const dt = Math.min((now - (last || now)) / 1000, 0.04); last = now;
    composition.rotation.x += ((pointerActive ? -pointer.y * 0.035 : 0) - composition.rotation.x) * dt * 1.4;
    composition.rotation.y += ((pointerActive ? pointer.x * 0.035 : 0) - composition.rotation.y) * dt * 1.1 + dt * 0.08;
    syncGeometry(now / 1000, dt); renderOnce(); raf = requestAnimationFrame(tick);
  };
  const update = () => {
    if (document.hidden || !visible || reduced) { if (raf) cancelAnimationFrame(raf); raf = 0; if (reduced && visible && !document.hidden) renderOnce(); }
    else if (!raf) raf = requestAnimationFrame(tick);
  };
  const observer = new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; update(); }); observer.observe(element);
  document.addEventListener('visibilitychange', update); renderOnce(); update();
  return () => {
    cancelAnimationFrame(raf); document.removeEventListener('visibilitychange', update);
    element.removeEventListener('pointermove', onPointer); element.removeEventListener('pointerleave', onLeave);
    observer.disconnect(); resize.disconnect(); surface.dispose(); edgeGeometry.dispose(); pointsGeometry.dispose();
    surfaceMaterial.dispose(); edgeMaterial.dispose(); pointsMaterial.dispose(); renderer.dispose(); element.replaceChildren();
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
