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
  }, []);

  return <div ref={host} className={`tetra tetra--${size} ${className}`} aria-label="Rotating wireframe tetrahedron" role="img">
    {fallback && <img src="/tetrahedron.svg" alt="Confluence tetrahedron mark" />}
  </div>;
}
