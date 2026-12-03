import { useState } from 'react';
import type { CallTreeNode, TraceEvent } from '../api/types';

function Node({node, depth, onSelect}: {node: CallTreeNode; depth: number; onSelect: (file: string, line: number) => void}) {
  const [open, setOpen] = useState(depth < 1);
  return <div className="tree-node">
    <div className="tree-row" style={{paddingLeft: `${depth * 1.1}rem`}}>
      {node.children.length ? <button className="tree-toggle" aria-label={`${open ? 'Collapse' : 'Expand'} ${node.function}`} onClick={() => setOpen(!open)}>{open ? '−' : '+'}</button> : <span className="tree-spacer" />}
      <button className="tree-function mono" onClick={() => onSelect(node.file, node.line)}>{node.function}</button><span className="tree-location">{node.file.split(/[\\/]/).at(-1)}:{node.line}</span>
      <span className="tree-duration mono">{node.duration_us.toLocaleString()} µs</span>{node.timeout_exceeded && <span className="severity severity--HIGH">TIMEOUT</span>}
    </div>
    {node.errors.map(error => <button key={String(error.event_id)} className="tree-evidence" onClick={() => onSelect(node.file, node.line)}>{String(error.event_type)} · source {node.file}:{node.line}</button>)}
    {open && node.children.map((child, index) => <Node key={`${child.function}-${index}`} node={child} depth={depth + 1} onSelect={onSelect} />)}
  </div>;
}

export function CallTree({nodes, events, onSource}: {nodes: CallTreeNode[]; events: TraceEvent[]; onSource: (file: string, line: number, event?: TraceEvent) => void}) {
  const [expanded, setExpanded] = useState(true);
  return <div className="tree">
    <button className="button button--quiet tree-expand" onClick={() => setExpanded(!expanded)}>{expanded ? 'Collapse tree' : 'Expand tree'}</button>
    {expanded && nodes.map((node, index) => <Node key={`${node.function}-${index}`} node={node} depth={0} onSelect={(file, line) => {
      const event = events.find(item => item.payload.file === file && item.payload.line === line);
      onSource(file, line, event);
    }} />)}
  </div>;
}
