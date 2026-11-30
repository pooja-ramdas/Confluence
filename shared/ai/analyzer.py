"""
Deterministic detection and offline Rule-Based Root Cause Analysis (RCA) engine.
"""

from typing import List, Dict, Any, Tuple
from datetime import datetime, timezone
import uuid
from shared.schemas.trace import TraceEvent
from shared.schemas.rca import AIInvestigation, RCAEvidence
from shared.ai.parser import TraceParser

class DeterministicAnalyzer:
    @staticmethod
    def analyze_events(events: List[TraceEvent]) -> Tuple[List[Dict[str, Any]], List[RCAEvidence]]:
        """
        Runs deterministic rule checks on trace events and extracts verified evidence.
        """
        findings: List[Dict[str, Any]] = []
        evidence: List[RCAEvidence] = []
        mem_info = TraceParser.extract_memory_lifecycles(events)

        # 1. Check for memory leaks
        for leak in mem_info["leaks"]:
            findings.append({
                "rule": "MEMORY_LEAK",
                "severity": "HIGH",
                "event_id": leak["event_id"],
                "description": f"Tracked memory leak of {leak['size']} bytes at pointer {leak['pointer']} allocated in {leak.get('file', 'unknown')}:{leak.get('line', 0)}",
                "function": "ct_malloc",
                "remediation": f"Add corresponding free() or CT_FREE() call for pointer allocated at {leak.get('file', 'unknown')}:{leak.get('line', 0)}"
            })
            evidence.append(RCAEvidence(
                event_id=leak["event_id"],
                event_type="MEMORY_LEAK",
                description=f"Leaked block: size={leak['size']} bytes, pointer={leak['pointer']}",
                timestamp_utc=datetime.now(timezone.utc).isoformat(),
                verified=True
            ))

        # 2. Check for double-free attempts
        for df in mem_info["double_frees"]:
            findings.append({
                "rule": "DOUBLE_FREE",
                "severity": "CRITICAL",
                "event_id": df["event_id"],
                "description": f"Double-free attempt intercepted for pointer {df['pointer']} at {df.get('file', 'unknown')}:{df.get('line', 0)}",
                "function": "ct_free",
                "remediation": f"Remove duplicate free call at {df.get('file', 'unknown')}:{df.get('line', 0)} and set pointer to NULL after freeing"
            })
            evidence.append(RCAEvidence(
                event_id=df["event_id"],
                event_type="DOUBLE_FREE_ATTEMPT",
                description=f"Intercepted double-free on pointer {df['pointer']}",
                timestamp_utc=df["timestamp_utc"],
                verified=True
            ))

        # 3. Check for invalid frees
        for inv in mem_info["invalid_frees"]:
            findings.append({
                "rule": "INVALID_FREE",
                "severity": "HIGH",
                "event_id": inv["event_id"],
                "description": f"Invalid free attempt on untracked or corrupted pointer {inv['pointer']} at {inv.get('file', 'unknown')}:{inv.get('line', 0)}",
                "function": "ct_free",
                "remediation": "Verify pointer origin before freeing; ensure pointer was allocated by tracked allocator"
            })
            evidence.append(RCAEvidence(
                event_id=inv["event_id"],
                event_type="INVALID_FREE_ATTEMPT",
                description=f"Invalid free on untracked pointer {inv['pointer']}",
                timestamp_utc=inv["timestamp_utc"],
                verified=True
            ))

        # 4. Check for events: Bounds violations, Timeouts, Alloc failures, Abnormal logs
        for ev in events:
            if ev.event_type == "BOUNDS_VIOLATION":
                findings.append({
                    "rule": "BOUNDS_VIOLATION",
                    "severity": "CRITICAL",
                    "event_id": ev.event_id,
                    "description": f"Array bounds violation in variable '{ev.payload.variable}': attempted access at index {ev.payload.access_index} but size is {ev.payload.bound_size} (in {ev.payload.file}:{ev.payload.line})",
                    "function": ev.payload.function or "array_subscript",
                    "remediation": f"Enforce index check 'index < {ev.payload.bound_size}' prior to array indexing in {ev.payload.file}"
                })
                evidence.append(RCAEvidence(
                    event_id=ev.event_id,
                    event_type=ev.event_type,
                    description=f"Index {ev.payload.access_index} out of bound {ev.payload.bound_size} on {ev.payload.variable}",
                    timestamp_utc=ev.timestamp_utc,
                    verified=True
                ))

            elif ev.event_type == "TIMEOUT_WARNING":
                findings.append({
                    "rule": "FUNCTION_TIMEOUT",
                    "severity": "MEDIUM",
                    "event_id": ev.event_id,
                    "description": f"Function '{ev.payload.function}' exceeded configured timeout threshold ({ev.payload.timeout_threshold_ms}ms) with duration {ev.payload.duration_us}us",
                    "function": ev.payload.function or "unknown",
                    "remediation": f"Profile and optimize '{ev.payload.function}', offload blocking I/O to worker thread, or increase timeout threshold"
                })
                evidence.append(RCAEvidence(
                    event_id=ev.event_id,
                    event_type=ev.event_type,
                    description=f"Function {ev.payload.function} exceeded threshold: duration={ev.payload.duration_us}us",
                    timestamp_utc=ev.timestamp_utc,
                    verified=True
                ))

            elif ev.event_type == "MEMORY_ALLOC_FAIL":
                findings.append({
                    "rule": "ALLOCATION_FAILURE",
                    "severity": "HIGH",
                    "event_id": ev.event_id,
                    "description": f"Memory allocation failed for size {ev.payload.size} in {ev.payload.file}:{ev.payload.line}",
                    "function": "ct_malloc",
                    "remediation": "Check system memory limits, validate requested size before allocation, and handle NULL return values safely"
                })
                evidence.append(RCAEvidence(
                    event_id=ev.event_id,
                    event_type=ev.event_type,
                    description=f"Allocation failure for size {ev.payload.size}",
                    timestamp_utc=ev.timestamp_utc,
                    verified=True
                ))

            elif ev.event_type == "LOG" and (ev.payload.level or 0) >= 40:
                findings.append({
                    "rule": "ERROR_LOG",
                    "severity": "MEDIUM",
                    "event_id": ev.event_id,
                    "description": f"Logged error [{ev.payload.error_code}]: {ev.payload.message} at {ev.payload.file}:{ev.payload.line}",
                    "function": "logger",
                    "remediation": "Investigate error root cause identified by error code and log message"
                })
                evidence.append(RCAEvidence(
                    event_id=ev.event_id,
                    event_type=ev.event_type,
                    description=f"Error log: {ev.payload.message}",
                    timestamp_utc=ev.timestamp_utc,
                    verified=True
                ))

        return findings, evidence

    @staticmethod
    def generate_offline_rca(session_id: str, events: List[TraceEvent]) -> AIInvestigation:
        """
        Produces a deterministic, rule-based RCA without requiring external LLM API calls.
        """
        findings, evidence = DeterministicAnalyzer.analyze_events(events)

        if not findings:
            return AIInvestigation(
                investigation_id=str(uuid.uuid4()),
                session_id=session_id,
                timestamp_utc=datetime.now(timezone.utc).isoformat(),
                analysis_mode="rule_based_offline",
                model_name="deterministic_rules_engine_v1",
                incident_summary="Trace analysis completed normally. No memory leaks, bounds violations, double-frees, or timeouts detected.",
                severity="LOW",
                suspected_root_causes=["None: execution finished within healthy parameters."],
                supporting_event_ids=[],
                evidence_items=[],
                affected_functions=[],
                alternative_explanations=[],
                recommended_remediations=["Maintain existing execution guards and continue routine monitoring."],
                uncertainty_and_limitations="Deterministic offline analysis only verifies instrumented points and tracked allocations."
            )

        # Compute max severity
        severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        max_sev = "LOW"
        for f in findings:
            if severity_rank.get(f["severity"], 1) > severity_rank.get(max_sev, 1):
                max_sev = f["severity"]

        root_causes = [f["description"] for f in findings]
        supporting_ids = [f["event_id"] for f in findings if f.get("event_id")]
        affected_funcs = list({f["function"] for f in findings if f.get("function")})
        remediations = list({f["remediation"] for f in findings if f.get("remediation")})

        summary = f"Identified {len(findings)} operational fault(s) including: {', '.join(list({f['rule'] for f in findings}))}."

        return AIInvestigation(
            investigation_id=str(uuid.uuid4()),
            session_id=session_id,
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            analysis_mode="rule_based_offline",
            model_name="deterministic_rules_engine_v1",
            incident_summary=summary,
            severity=max_sev,
            suspected_root_causes=root_causes,
            supporting_event_ids=supporting_ids,
            evidence_items=evidence,
            affected_functions=affected_funcs,
            alternative_explanations=[
                "High system workload or I/O contention causing unexpected latency",
                "Transient resource exhaustion or uninitialized external pointers"
            ],
            recommended_remediations=remediations,
            uncertainty_and_limitations="Deterministic offline analysis is based on programmatic rule evaluation without LLM reasoning. Uninstrumented external libraries are not covered."
        )
