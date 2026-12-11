import { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';

type Props = { size?: 'small' | 'hero'; className?: string };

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
    if (size === 'hero') {
      const scene = new THREE.Scene();
      const camera = new THREE.PerspectiveCamera(35, 1, 0.1, 20);
      camera.position.set(0, 0, 4.2);
      const composition = new THREE.Group(); scene.add(composition);
      const geometry = new THREE.TetrahedronGeometry(1, 0);
      const edgeGeometry = new THREE.EdgesGeometry(geometry);
      const faceMaterial = new THREE.MeshBasicMaterial({color: '#c8d1ad', transparent: true, opacity: 0.085, side: THREE.DoubleSide, depthWrite: false});
      const faces = new THREE.InstancedMesh(geometry, faceMaterial, 21);
      faces.instanceMatrix.setUsage(THREE.DynamicDrawUsage); faces.frustumCulled = false;
      composition.add(faces);
      const baseEdge = new THREE.Color('#8e997a'); const hotEdge = new THREE.Color('#e0e9c2');
      const baseVertex = new THREE.Color('#c8d1ad'); const hotVertex = new THREE.Color('#f0f2dc');
      const baseFace = new THREE.Color('#c8d1ad'); const hotFace = new THREE.Color('#e0e9c2');
      const nodes: Array<{position: THREE.Vector3; scale: number; rotation: THREE.Euler; offset: THREE.Vector3; target: THREE.Vector3; edge: THREE.LineSegments; points: THREE.Points; edgeMaterial: THREE.LineBasicMaterial; pointMaterial: THREE.PointsMaterial; highlight: number}> = [];
      const directions = geometry.attributes.position;
      const outer: THREE.Vector3[] = [];
      for (let i = 0; i < 4; i++) outer.push(new THREE.Vector3(directions.getX(i), directions.getY(i), directions.getZ(i)).normalize());
      const placements: Array<{position: THREE.Vector3; scale: number; rotation: THREE.Euler}> = [{position: new THREE.Vector3(), scale: 0.72, rotation: new THREE.Euler(0.12, 0.18, 0)}];
      for (let i = 0; i < 4; i++) {
        const center = outer[i].clone().multiplyScalar(0.86);
        placements.push({position: center, scale: 0.43, rotation: new THREE.Euler(i * 0.23, i * 0.61, i * 0.17)});
        const basis = outer[(i + 1) % 4].clone().add(outer[(i + 2) % 4]).normalize();
        const tangent = outer[i].clone().cross(basis).normalize();
        for (let j = 0; j < 4; j++) {
          const angle = j * Math.PI / 2;
          const offset = basis.clone().multiplyScalar(Math.cos(angle)).addScaledVector(tangent, Math.sin(angle)).multiplyScalar(0.42);
          placements.push({position: center.clone().add(offset), scale: 0.205, rotation: new THREE.Euler(i * 0.2 + j * 0.31, j * 0.72, i * 0.15)});
        }
      }
      const scratch = new THREE.Object3D(); const color = new THREE.Color();
      for (const [index, item] of placements.entries()) {
        const edgeMaterial = new THREE.LineBasicMaterial({color: baseEdge, transparent: true, opacity: 0.66, depthWrite: false});
        const pointMaterial = new THREE.PointsMaterial({color: baseVertex, size: 0.037, sizeAttenuation: true, transparent: true, opacity: 0.9});
        const edge = new THREE.LineSegments(edgeGeometry, edgeMaterial);
        const points = new THREE.Points(geometry, pointMaterial);
        composition.add(edge, points);
        nodes.push({position: item.position, scale: item.scale, rotation: item.rotation, offset: new THREE.Vector3(), target: new THREE.Vector3(), edge, points, edgeMaterial, pointMaterial, highlight: 0});
        scratch.position.copy(item.position); scratch.rotation.copy(item.rotation); scratch.scale.setScalar(item.scale); scratch.updateMatrix();
        faces.setMatrixAt(index, scratch.matrix); faces.setColorAt(index, color.set('#c8d1ad').multiplyScalar(index === 0 ? 1.15 : 0.8 + (index % 4) * 0.05));
        edge.position.copy(item.position); edge.rotation.copy(item.rotation); edge.scale.setScalar(item.scale);
        points.position.copy(item.position); points.rotation.copy(item.rotation); points.scale.setScalar(item.scale);
      }
      const syncNode = (index: number, node: typeof nodes[number]) => {
        scratch.position.copy(node.position).add(node.offset); scratch.rotation.copy(node.rotation); scratch.scale.setScalar(node.scale * (1 + node.highlight * 0.035)); scratch.updateMatrix();
        faces.setMatrixAt(index, scratch.matrix);
        color.copy(baseEdge).lerp(hotEdge, node.highlight); node.edgeMaterial.color.copy(color); node.edgeMaterial.opacity = 0.56 + node.highlight * 0.4;
        color.copy(baseVertex).lerp(hotVertex, node.highlight); node.pointMaterial.color.copy(color); node.pointMaterial.size = 0.034 + node.highlight * 0.028;
        color.copy(baseFace).lerp(hotFace, node.highlight * 0.72); faces.setColorAt(index, color);
        node.edge.position.copy(scratch.position); node.edge.rotation.copy(scratch.rotation); node.edge.scale.copy(scratch.scale);
        node.points.position.copy(scratch.position); node.points.rotation.copy(scratch.rotation); node.points.scale.copy(scratch.scale);
      };
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5)); renderer.setClearColor(0x000000, 0); renderer.outputColorSpace = THREE.SRGBColorSpace;
      element.replaceChildren(renderer.domElement); renderer.domElement.setAttribute('aria-hidden', 'true'); renderer.domElement.style.touchAction = 'pan-y';
      let visible = true; let raf = 0; let pointerActive = false; let pointerX = 0; let pointerY = 0; let currentRotX = 0; let currentRotY = 0; let previous = 0;
      const resize = new ResizeObserver(() => { const {width, height} = element.getBoundingClientRect(); if (!width || !height) return; renderer.setSize(width, height, false); camera.aspect = width / height; camera.updateProjectionMatrix(); if (!document.hidden && visible) renderer.render(scene, camera); });
      resize.observe(element);
      const onPointer = (event: PointerEvent) => { const rect = element.getBoundingClientRect(); const nx = ((event.clientX - rect.left) / rect.width) * 2 - 1; const ny = 1 - ((event.clientY - rect.top) / rect.height) * 2; pointerX = nx * camera.aspect * 1.32; pointerY = ny * 1.32; pointerActive = true; if (reduced) renderOnce(); };
      const onLeave = () => { pointerActive = false; if (reduced) renderOnce(); };
      element.addEventListener('pointermove', onPointer, {passive: true}); element.addEventListener('pointerleave', onLeave);
      const renderOnce = () => { renderer.render(scene, camera); };
      const tick = (time: number) => {
        raf = 0; if (document.hidden || !visible || reduced) return;
        const dt = Math.min((time - (previous || time)) / 1000, 0.05); previous = time;
        const ease = 1 - Math.exp(-dt * 4.8); const targetRotX = pointerActive ? -pointerY * 0.23 : 0; const targetRotY = pointerActive ? pointerX * 0.23 : 0;
        currentRotX += (targetRotX - currentRotX) * ease; currentRotY += (targetRotY - currentRotY) * ease;
        composition.rotation.x = currentRotX + Math.sin(time * 0.00016) * 0.14; composition.rotation.y = currentRotY + time * 0.00011; composition.rotation.z = Math.sin(time * 0.00013) * 0.035;
        const localEase = 1 - Math.exp(-dt * 7);
        for (const [index, node] of nodes.entries()) {
          const dx = node.position.x - pointerX; const dy = node.position.y - pointerY; const distance = Math.hypot(dx, dy);
          const influence = pointerActive ? Math.max(0, 1 - distance / 0.83) : 0;
          node.target.set(pointerActive ? (dx / (distance || 1)) * influence * 0.12 : 0, pointerActive ? (dy / (distance || 1)) * influence * 0.12 : 0, influence * 0.045);
          node.offset.lerp(node.target, localEase); node.highlight += (influence - node.highlight) * localEase;
          node.rotation.x += ((placements[index].rotation.x + pointerY * influence * 0.12) - node.rotation.x) * localEase;
          node.rotation.y += ((placements[index].rotation.y - pointerX * influence * 0.12) - node.rotation.y) * localEase;
          syncNode(index, node);
        }
        faces.instanceMatrix.needsUpdate = true; faces.instanceColor!.needsUpdate = true; renderOnce(); raf = requestAnimationFrame(tick);
      };
      const update = () => { if (document.hidden || !visible || reduced) { if (raf) cancelAnimationFrame(raf); raf = 0; if (reduced && visible && !document.hidden) renderOnce(); } else if (!raf) raf = requestAnimationFrame(tick); };
      const observer = new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; update(); }); observer.observe(element);
      document.addEventListener('visibilitychange', update); renderOnce(); update();
      return () => { cancelAnimationFrame(raf); document.removeEventListener('visibilitychange', update); element.removeEventListener('pointermove', onPointer); element.removeEventListener('pointerleave', onLeave); observer.disconnect(); resize.disconnect(); geometry.dispose(); edgeGeometry.dispose(); faceMaterial.dispose(); for (const node of nodes) { node.edgeMaterial.dispose(); node.pointMaterial.dispose(); } renderer.dispose(); element.replaceChildren(); };
    }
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

  return <div ref={host} className={`tetra tetra--${size} ${className}`} aria-label={size === 'hero' ? 'Interactive tessellation of 21 wireframe tetrahedrons' : 'Rotating wireframe tetrahedron'} role="img">
    {fallback && <img src="/tetrahedron.svg" alt="Confluence tetrahedron mark" />}
  </div>;
}
