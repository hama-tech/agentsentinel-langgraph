"""
agentsentinel-langgraph
=======================
Security scanner for LangGraph agent workflows.
Powered by AgentSentinel on SingularityNET mainnet.

Usage:
    from agentsentinel_langgraph import scan_graph, SecureGraph

    # Scan a compiled graph
    graph = builder.compile()
    report = scan_graph(graph)
    report.print()

    # Scan the StateGraph builder before compilation
    report = scan_graph(builder)
    report.print()
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

__version__ = "0.1.0"
__author__  = "NeuralSentinel"
__email__   = "medhasni760@gmail.com"

_DEFAULT_ENDPOINT = os.environ.get("AGENTSENTINEL_ENDPOINT", "localhost:7009")
_DEFAULT_SNET_URL = (
    "https://marketplace.singularitynet.io/servicedetails/org/"
    "neuralsentinel/service/agentsentinel-scanner/tab/0"
)

# ─────────────────────────────────────────────────────────────────
# Data classes (shared with other plugins)
# ─────────────────────────────────────────────────────────────────
@dataclass
class Finding:
    category: str; category_name: str; severity: str
    description: str; evidence: str; agent_name: str
    remediation: str; cwe: str

    def __str__(self):
        return f"[{self.severity:8}] {self.category} — {self.description[:70]}"


@dataclass
class ScanReport:
    risk_level: str; risk_score: float; finding_count: int
    duration_ms: int; framework: str
    findings: List[Finding] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def critical(self): return [f for f in self.findings if f.severity == "CRITICAL"]
    @property
    def high(self):     return [f for f in self.findings if f.severity == "HIGH"]

    def print(self):
        C = {"CRITICAL":"\033[91m","HIGH":"\033[93m","MEDIUM":"\033[94m","LOW":"\033[92m"}
        R = "\033[0m"; B = "\033[1m"
        print(f"\n{B}AgentSentinel Security Report — LangGraph{R}")
        print("=" * 60)
        print(f"  Risk Level : {C.get(self.risk_level,'')}{B}{self.risk_level}{R}")
        print(f"  Risk Score : {self.risk_score:.0f}/100")
        print(f"  Findings   : {self.finding_count}")
        print(f"  Duration   : {self.duration_ms}ms")
        if self.error:
            print(f"\n  ⚠ Error: {self.error}")
            return
        if not self.findings:
            print(f"\n  ✅ No security issues found.")
        else:
            print(f"\n  Findings:")
            for f in self.findings:
                print(f"  {C.get(f.severity,'')}[{f.severity:8}]{R} {f.category} — {f.description[:65]}")
                print(f"             Fix: {f.remediation[:70]}")
        print(f"\n  Full service: {_DEFAULT_SNET_URL}")
        print("=" * 60 + "\n")

    def to_dict(self) -> Dict:
        return {"risk_level": self.risk_level, "risk_score": self.risk_score,
                "finding_count": self.finding_count, "framework": self.framework,
                "findings": [{"category": f.category, "severity": f.severity,
                               "description": f.description, "remediation": f.remediation}
                              for f in self.findings]}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


# ─────────────────────────────────────────────────────────────────
# LangGraph → JSON serializer
# ─────────────────────────────────────────────────────────────────
def _graph_to_json(graph_or_builder) -> str:
    payload: Dict[str, Any] = {"framework": "langgraph", "nodes": [], "edges": []}

    # Handle both StateGraph builder and compiled graph
    obj = graph_or_builder

    # Try to get nodes
    nodes = (getattr(obj, "nodes", None)
             or getattr(obj, "_nodes", None)
             or getattr(getattr(obj, "builder", None), "nodes", None)
             or {})

    if hasattr(nodes, "items"):
        for node_name, node_fn in nodes.items():
            node_info: Dict[str, Any] = {"name": str(node_name)}
            # Try to get function name / docstring
            fn = node_fn
            if callable(fn):
                node_info["function"] = getattr(fn, "__name__", str(fn))
                doc = getattr(fn, "__doc__", "") or ""
                if doc:
                    node_info["description"] = doc[:300]
            payload["nodes"].append(node_info)

    # Try to get edges
    edges = (getattr(obj, "edges", None)
             or getattr(obj, "_edges", None)
             or [])
    if hasattr(edges, "__iter__"):
        for edge in edges:
            if hasattr(edge, "__iter__") and not isinstance(edge, str):
                try:
                    payload["edges"].append(list(edge))
                except Exception:
                    payload["edges"].append(str(edge))

    # Config / compile options
    config = getattr(obj, "config", None) or {}
    if config:
        payload["config"] = {str(k): str(v) for k, v in (
            config.items() if hasattr(config, "items") else [])}

    # Checkpointer
    checkpointer = getattr(obj, "checkpointer", None)
    payload["checkpointer"] = str(checkpointer) if checkpointer else None

    # Interrupt points
    for attr in ("interrupt_before", "interrupt_after"):
        val = getattr(obj, attr, None)
        if val is not None:
            payload[attr] = list(val) if hasattr(val, "__iter__") else str(val)

    # Recursion limit
    rl = getattr(obj, "recursion_limit", None)
    if rl is not None:
        payload["recursion_limit"] = rl

    return json.dumps(payload, default=str)


# ─────────────────────────────────────────────────────────────────
# Scanner
# ─────────────────────────────────────────────────────────────────
def _call_agentsentinel(workflow_json, endpoint, intensity, caller_id) -> ScanReport:
    try:
        import grpc
        try:
            import agentsentinel_pb2
            import agentsentinel_pb2_grpc
        except ImportError:
            return _fallback_scan(workflow_json)

        channel = grpc.insecure_channel(endpoint)
        stub    = agentsentinel_pb2_grpc.AgentSentinelServiceStub(channel)
        req     = agentsentinel_pb2.WorkflowScanRequest(
            workflow_json=workflow_json, framework="langgraph",
            intensity=intensity, caller_id=caller_id)
        resp = stub.ScanWorkflow(req, timeout=30)

        return ScanReport(
            risk_level=resp.risk_level, risk_score=resp.risk_score,
            finding_count=resp.finding_count, duration_ms=resp.duration_ms,
            framework="langgraph",
            findings=[Finding(category=f.category, category_name=f.category_name,
                              severity=f.severity, description=f.description,
                              evidence=f.evidence, agent_name=f.agent_name,
                              remediation=f.remediation, cwe=f.cwe)
                      for f in resp.findings])
    except Exception as exc:
        return ScanReport(risk_level="ERROR", risk_score=0,
                          finding_count=0, duration_ms=0,
                          framework="langgraph", error=str(exc))


def _fallback_scan(workflow_json: str) -> ScanReport:
    import re
    findings = []
    text = workflow_json

    checks = [
        ("HIGH",   "AGT08", "No interrupt points — fully autonomous execution",
         r'"interrupt_before"\s*:\s*\[\]'),
        ("HIGH",   "AGT08", "Very high recursion limit — infinite loop risk",
         r'"recursion_limit"\s*:\s*(\d{4,}|null)'),
        ("MEDIUM", "AGT03", "No checkpointer — cannot audit agent actions",
         r'"checkpointer"\s*:\s*null'),
        ("HIGH",   "AGT02", "Shell/exec node detected in graph",
         r'"function"\s*:\s*"[^"]*\b(bash|shell|exec|eval|run_code)\b[^"]*"'),
        ("HIGH",   "AGT05", "Credential pattern in graph config",
         r'"(api[_-]?key|password|secret|token)"\s*:\s*"[^"]{8,}"'),
    ]

    for severity, category, description, pattern in checks:
        if re.search(pattern, text, re.IGNORECASE):
            findings.append(Finding(category=category, category_name="Local Check",
                severity=severity, description=description,
                evidence="pattern matched", agent_name="",
                remediation="Review and restrict this configuration.", cwe="CWE-284"))

    w = {"CRITICAL":25,"HIGH":10,"MEDIUM":4,"LOW":1}
    score = min(sum(w.get(f.severity,1) for f in findings), 100)
    risk = ("CRITICAL" if any(f.severity=="CRITICAL" for f in findings)
            else "HIGH" if score>=40 else "MEDIUM" if score>=15
            else "LOW" if findings else "SAFE")

    return ScanReport(risk_level=risk, risk_score=float(score),
                      finding_count=len(findings), duration_ms=0,
                      framework="langgraph (local fallback)", findings=findings)


# ─────────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────────
def scan_graph(
    graph_or_builder,
    endpoint:  str = _DEFAULT_ENDPOINT,
    intensity: str = "standard",
    caller_id: str = "agentsentinel-langgraph",
) -> ScanReport:
    """
    Scan a LangGraph StateGraph or compiled graph for security vulnerabilities.

    Args:
        graph_or_builder: A LangGraph StateGraph builder or compiled graph.
        endpoint:  AgentSentinel gRPC endpoint (default: localhost:7009).
        intensity: "quick" | "standard" | "comprehensive"
        caller_id: Identifier for audit logs.

    Returns:
        ScanReport with risk level, score, and findings.

    Example:
        from langgraph.graph import StateGraph
        from agentsentinel_langgraph import scan_graph

        builder = StateGraph(MyState)
        builder.add_node("agent", my_agent_fn)
        builder.add_edge(START, "agent")

        # Scan before compiling
        report = scan_graph(builder)
        report.print()

        graph = builder.compile()
    """
    workflow_json = _graph_to_json(graph_or_builder)
    return _call_agentsentinel(workflow_json, endpoint, intensity, caller_id)


class SecureGraph:
    """
    Wrapper that scans a LangGraph before allowing execution.

    Example:
        graph = builder.compile()
        secure = SecureGraph(graph, block_on="CRITICAL")
        secure.scan()

        # Then use graph normally
        result = graph.invoke({"messages": [...]})
    """
    def __init__(self, graph, block_on="CRITICAL",
                 endpoint=_DEFAULT_ENDPOINT, intensity="standard", verbose=True):
        self.graph     = graph
        self.block_on  = block_on
        self.endpoint  = endpoint
        self.intensity = intensity
        self.verbose   = verbose
        self.report: Optional[ScanReport] = None

    def scan(self) -> ScanReport:
        self.report = scan_graph(self.graph, self.endpoint, self.intensity)
        if self.verbose:
            self.report.print()
        sev_order = {"LOW":1,"MEDIUM":2,"HIGH":3,"CRITICAL":4}
        block_val = sev_order.get(self.block_on, 4)
        for f in (self.report.findings or []):
            if sev_order.get(f.severity, 0) >= block_val:
                raise SecurityError(
                    f"AgentSentinel blocked graph: [{f.severity}] {f.description[:80]}")
        return self.report

    def invoke(self, *args, **kwargs):
        """Scan then invoke — convenience method."""
        self.scan()
        return self.graph.invoke(*args, **kwargs)


class SecurityError(Exception):
    pass
