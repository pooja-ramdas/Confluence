import { Suspense, lazy, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { requireApiBase, getApiBase } from './api/client';
import { Loading, Shell, useApi } from './components/Shared';
import Home from './pages/Home';

const Overview = lazy(() => import('./pages/Overview'));
const CallTrace = lazy(() => import('./pages/CallTrace'));
const Netwatch = lazy(() => import('./pages/Netwatch'));
const SecureOps = lazy(() => import('./pages/SecureOps'));
const Reports = lazy(() => import('./pages/Reports'));
const Docs = lazy(() => import('./pages/Docs'));
const Connection = lazy(() => import('./pages/Connection'));

export default function App() {
  const [authorized, setAuthorized] = useState(false);
  const [apiBase, setApiOrigin] = useState(getApiBase());
  const health = useApi(signal => fetch(`${requireApiBase()}/health`, {signal}).then(response => { if (!response.ok) throw new Error(`${response.status} ${response.statusText}`); return response.json() as Promise<{status: string}>; }), [], 15000);
  return <BrowserRouter><Shell connected={health.data ? true : health.error ? false : null} apiBase={apiBase}>
    <Suspense fallback={<Loading label="Loading module" />}>
      <Routes>
        <Route path="/" element={<Home />} />
        <Route path="/overview" element={<Overview />} />
        <Route path="/calltrace" element={<CallTrace />} />
        <Route path="/netwatch" element={<Netwatch />} />
        <Route path="/secureops" element={<SecureOps authorized={authorized} />} />
        <Route path="/reports" element={<Reports authorized={authorized} />} />
        <Route path="/docs" element={<Docs />} />
        <Route path="/connection" element={<Connection authorized={authorized} onAuthorized={setAuthorized} onBaseChange={setApiOrigin} />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Suspense>
  </Shell></BrowserRouter>;
}
