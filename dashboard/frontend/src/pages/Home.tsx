import { Link } from 'react-router-dom';
import { lazy, Suspense, useEffect, useState } from 'react';
import { navigation } from '../components/Shared';
import { getApiBase } from '../api/client';

const Tetrahedron = lazy(() => import('../components/Tetrahedron').then(module => ({default: module.Tetrahedron})));

const modules = [
  {id: '01', title: 'CallTrace-C', path: '/calltrace', desc: 'Native function traces, memory lifecycles and evidence-linked root cause analysis.'},
  {id: '02', title: 'NetWatch AI', path: '/netwatch', desc: 'Process, host and interface telemetry with anomaly detection and replay.'},
  {id: '03', title: 'SecureOps Agent', path: '/secureops', desc: 'Bounded security investigations and review-gated remediation.'},
];

export default function Home() {
  const [animationReady, setAnimationReady] = useState(false);
  useEffect(() => {
    let secondFrame = 0;
    const firstFrame = requestAnimationFrame(() => { secondFrame = requestAnimationFrame(() => setAnimationReady(true)); });
    return () => { cancelAnimationFrame(firstFrame); cancelAnimationFrame(secondFrame); };
  }, []);
  return <div className="home-page">
    <section className="hero"><div className="hero-copy"><div className="eyebrow"><span className="module-index">PLATFORM / 00</span> UNIFIED ENGINEERING CONSOLE</div><h1>See the system.<br /><em>Understand the failure.</em></h1>
      <p className="hero-subtitle">Intelligent Runtime Diagnostics, Network Observability &amp; DevSecOps Automation.</p>
      <p className="hero-body">One evidence chain from native execution to network behavior to secure change review.</p>
      <div className="hero-actions"><Link className="button button--primary" to="/overview">Explore system overview <span>↗</span></Link><a className="button button--quiet" href="https://github.com/pooja-ramdas/Confluence" target="_blank" rel="noreferrer">Repository <span>↗</span></a></div>
      <div className="hero-note"><span className="state-dot" /> Dashboard reads from the configured FastAPI service. Recorded sessions are labeled by their source.</div>
    </div><div className="hero-object">{animationReady ? <Suspense fallback={<div className="tetra tetra--hero" aria-hidden="true" />}><Tetrahedron size="hero" /></Suspense> : <div className="tetra tetra--hero" aria-hidden="true" />}</div></section>
    <section className="module-section"><div className="section-head"><div><div className="eyebrow">PLATFORM MODULES</div><h2>Three lenses. One incident record.</h2></div><Link to="/docs" className="text-link">System architecture ↗</Link></div>
      <div className="module-grid">{modules.map(module => <Link className="module-card" key={module.id} to={module.path}><div className="module-card-top"><span className="mono">MODULE {module.id}</span><span>↗</span></div><h3>{module.title}</h3><p>{module.desc}</p><span className="module-card-cta">OPEN MODULE <b>→</b></span></Link>)}</div>
    </section>
    <section className="home-lower"><div className="home-architecture"><div className="eyebrow">DATA PATH / 01—03</div><h2>From signal to reviewed change.</h2><div className="architecture-line">{['Collect', 'Correlate', 'Investigate', 'Review'].map((item, index) => <div key={item}><span className="mono">0{index + 1}</span><strong>{item}</strong>{index < 3 && <i />}</div>)}</div><p>Native traces and telemetry enter through authenticated ingestion APIs. Investigations link back to event evidence; remediation stays isolated and approval gated.</p></div>
      <div className="home-capability"><div className="eyebrow">DATA MODES</div><h3>Live · replay · demo</h3><p>Live values require an attached collector. Cisco replay and controlled demo sessions are identified by the backend source scope and timestamps.</p><Link to="/netwatch">Inspect telemetry modes ↗</Link></div></section>
    <div className="home-bottomline"><span>OPENAPI / <a href={`${getApiBase()}/api/docs`} target="_blank" rel="noreferrer">API REFERENCE ↗</a></span><span>MODULE ROUTES / {navigation.length.toString().padStart(2, '0')}</span><span>RELEASE / <a href="https://github.com/pooja-ramdas/Confluence/releases" target="_blank" rel="noreferrer">CHECK FOR LIBRARY DOWNLOADS ↗</a></span></div>
  </div>;
}
