"""
JSONL Trace parser, call-tree reconstructor, and memory lifecycle analyzer.
"""

import json
from typing import List, Dict, Any, Optional
from pathlib import Path
from shared.schemas.trace import TraceEvent, CallTreeNode

class TraceParser:
    @staticmethod
    def parse_jsonl_file(file_path: str) -> List[TraceEvent]:
        events = []
        path = Path(file_path)
        if not path.exists():
            return events

        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    events.append(TraceEvent.model_validate(data))
                except Exception as e:
                    # Skip malformed lines or corrupted records
                    continue
        return events

    @staticmethod
    def parse_jsonl_lines(lines: List[str]) -> List[TraceEvent]:
        events = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                events.append(TraceEvent.model_validate(data))
            except Exception:
                continue
        return events

    @staticmethod
    def reconstruct_call_trees(events: List[TraceEvent]) -> List[CallTreeNode]:
        """
        Reconstructs the hierarchical call tree for each root function invocation per thread.
        """
        root_nodes: List[CallTreeNode] = []
        thread_stacks: Dict[int, List[CallTreeNode]] = {}

        for ev in events:
            tid = ev.tid
            if tid not in thread_stacks:
                thread_stacks[tid] = []

            stack = thread_stacks[tid]

            if ev.event_type == "FUNCTION_ENTER":
                node = CallTreeNode(
                    function=ev.payload.function or "unknown",
                    file=ev.payload.file or "",
                    line=ev.payload.line or 0,
                    call_depth=ev.payload.call_depth or len(stack),
                    entry_timestamp_us=ev.timestamp_us,
                    timeout_threshold_ms=ev.payload.timeout_threshold_ms or 0
                )
                if stack:
                    stack[-1].children.append(node)
                else:
                    root_nodes.append(node)
                stack.append(node)

            elif ev.event_type == "FUNCTION_EXIT":
                if stack:
                    curr = stack.pop()
                    curr.duration_us = ev.payload.duration_us or (ev.timestamp_us - curr.entry_timestamp_us)
                    curr.timeout_exceeded = bool(ev.payload.timeout_exceeded)

            elif ev.event_type in ("LOG", "TIMEOUT_WARNING", "BOUNDS_VIOLATION"):
                if stack:
                    stack[-1].errors.append({
                        "event_id": ev.event_id,
                        "event_type": ev.event_type,
                        "timestamp_utc": ev.timestamp_utc,
                        "payload": ev.payload.model_dump()
                    })

            elif ev.event_type in ("MEMORY_ALLOC", "MEMORY_FREE", "DOUBLE_FREE_ATTEMPT", "INVALID_FREE_ATTEMPT", "MEMORY_LEAK"):
                if stack:
                    stack[-1].memory_events.append({
                        "event_id": ev.event_id,
                        "event_type": ev.event_type,
                        "timestamp_utc": ev.timestamp_utc,
                        "payload": ev.payload.model_dump()
                    })

        return root_nodes

    @staticmethod
    def extract_memory_lifecycles(events: List[TraceEvent]) -> Dict[str, Any]:
        """
        Computes memory allocations, frees, outstanding blocks, and unmatched leaks.
        """
        active_allocs: Dict[str, Dict[str, Any]] = {}
        completed_lifecycles: List[Dict[str, Any]] = []
        leaks: List[Dict[str, Any]] = []
        invalid_frees: List[Dict[str, Any]] = []
        double_frees: List[Dict[str, Any]] = []

        for ev in events:
            ptr = ev.payload.pointer
            if ev.event_type == "MEMORY_ALLOC" and ptr:
                active_allocs[ptr] = {
                    "alloc_event_id": ev.event_id,
                    "pointer": ptr,
                    "size": ev.payload.size or 0,
                    "file": ev.payload.file,
                    "line": ev.payload.line,
                    "alloc_timestamp_us": ev.timestamp_us,
                    "alloc_timestamp_utc": ev.timestamp_utc
                }
            elif ev.event_type == "MEMORY_FREE" and ptr:
                if ptr in active_allocs:
                    rec = active_allocs.pop(ptr)
                    rec["free_event_id"] = ev.event_id
                    rec["free_timestamp_us"] = ev.timestamp_us
                    rec["free_timestamp_utc"] = ev.timestamp_utc
                    rec["lifetime_us"] = ev.payload.lifetime_us or (ev.timestamp_us - rec["alloc_timestamp_us"])
                    completed_lifecycles.append(rec)
            elif ev.event_type == "MEMORY_LEAK":
                leaks.append({
                    "event_id": ev.event_id,
                    "pointer": ptr,
                    "size": ev.payload.size,
                    "file": ev.payload.file,
                    "line": ev.payload.line,
                    "lifetime_us": ev.payload.lifetime_us
                })
            elif ev.event_type == "DOUBLE_FREE_ATTEMPT":
                double_frees.append({
                    "event_id": ev.event_id,
                    "pointer": ptr,
                    "file": ev.payload.file,
                    "line": ev.payload.line,
                    "timestamp_utc": ev.timestamp_utc
                })
            elif ev.event_type == "INVALID_FREE_ATTEMPT":
                invalid_frees.append({
                    "event_id": ev.event_id,
                    "pointer": ptr,
                    "file": ev.payload.file,
                    "line": ev.payload.line,
                    "timestamp_utc": ev.timestamp_utc
                })

        # Any active allocation not explicitly freed is also a leak
        for ptr, rec in active_allocs.items():
            if not any(lk.get("pointer") == ptr for lk in leaks):
                leaks.append({
                    "event_id": rec["alloc_event_id"],
                    "pointer": ptr,
                    "size": rec["size"],
                    "file": rec["file"],
                    "line": rec["line"],
                    "lifetime_us": 0
                })

        return {
            "completed_lifecycles": completed_lifecycles,
            "active_unfreed_allocations": list(active_allocs.values()),
            "leaks": leaks,
            "double_frees": double_frees,
            "invalid_frees": invalid_frees,
            "total_allocated_count": len(completed_lifecycles) + len(active_allocs),
            "total_freed_count": len(completed_lifecycles),
            "unmatched_leak_count": len(leaks)
        }
