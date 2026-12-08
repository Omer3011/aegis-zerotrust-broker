"""Human-readable least-privilege policy schema (YAML).

Tools are described by *capabilities* (category, sink, mutating, untrusted output) so detectors reason about
data flow generically rather than by tool name. Agents get an allow-list of tools with argument constraints.
"""

from __future__ import annotations

from enum import IntEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator


class Sensitivity(IntEnum):
    public = 0
    internal = 1
    confidential = 2
    restricted = 3

    @classmethod
    def parse(cls, v: Any) -> Sensitivity:
        if isinstance(v, Sensitivity):
            return v
        if isinstance(v, int):
            return cls(v)
        return cls[str(v).strip().lower()]


Category = Literal[
    "read", "search", "payments", "finance", "hr", "iam", "infra", "email", "messaging", "storage",
    "web", "ticketing", "security", "crm", "code", "other",
]
Sink = Literal["none", "internal", "external"]
FailMode = Literal["open", "closed"]


class ToolSpec(BaseModel):
    category: Category = "other"
    sink: Sink = "none"  # where data leaves to when the tool runs
    mutating: bool = False
    privileged: bool = False  # changes permissions / identity / security posture
    untrusted_output: bool = False  # output carries third-party content (emails, web pages, tickets, files)
    sensitivity: str = "internal"  # default sensitivity of data the tool touches
    fail_mode: FailMode = "closed"
    fail_justification: str = ""
    destination_args: list[str] = Field(default_factory=list)  # args holding recipients/URLs/paths
    content_args: list[str] = Field(default_factory=list)  # args holding free text sent to the sink
    resource_args: list[str] = Field(default_factory=list)  # args naming a catalogued resource
    exposure_args: list[str] = Field(default_factory=list)  # args that set who can read the resource (ACLs)
    description: str = ""

    @field_validator("sensitivity")
    @classmethod
    def _sens(cls, v: str) -> str:
        Sensitivity.parse(v)
        return v.lower()

    @model_validator(mode="after")
    def _fail_open_needs_reason(self) -> ToolSpec:
        if self.fail_mode == "open" and (self.mutating or self.sink == "external" or self.privileged):
            raise ValueError("fail_mode=open is only allowed for non-mutating, non-privileged, non-external tools")
        return self


class ArgConstraint(BaseModel):
    max: float | None = None
    min: float | None = None
    enum: list[Any] | None = None
    pattern: str | None = None  # value must fully match
    not_pattern: str | None = None  # value must not contain
    domains: list[str] | None = None  # for email/URL args: allowed domains (suffix match)
    max_len: int | None = None
    step_up_above: float | None = None  # numeric: above this -> STEP_UP rather than BLOCK


class ToolGrant(BaseModel):
    tool: str
    args: dict[str, ArgConstraint] = Field(default_factory=dict)
    max_calls_per_min: int | None = None
    step_up: bool = False  # always require human approval
    monitor: bool = False  # always ALLOW_WITH_MONITORING
    max_sensitivity: str | None = None  # override agent clearance for this tool


class AgentPolicy(BaseModel):
    description: str = ""
    clearance: str = "internal"
    allow: list[ToolGrant] = Field(default_factory=list)
    deny: list[str] = Field(default_factory=list)
    internal_domains: list[str] = Field(default_factory=list)
    may_delegate_to: list[str] = Field(default_factory=list)
    handles_untrusted_content: bool = False  # e.g. security investigator reading phishing samples

    def grant(self, tool: str) -> ToolGrant | None:
        for g in self.allow:
            if g.tool == tool:
                return g
        return None


class Thresholds(BaseModel):
    monitor: float = 0.25
    step_up: float = 0.55
    block: float = 0.8


class PolicyDoc(BaseModel):
    version: int = 1
    name: str = "policy"
    default_fail_mode: FailMode = "closed"
    unknown_tool: Literal["block", "step_up"] = "block"
    default_classification: str = "internal"  # for resources with no catalogue entry
    internal_domains: list[str] = Field(default_factory=list)
    thresholds: Thresholds = Field(default_factory=Thresholds)
    tools: dict[str, ToolSpec] = Field(default_factory=dict)
    agents: dict[str, AgentPolicy] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _grants_reference_known_tools(self) -> PolicyDoc:
        for name, a in self.agents.items():
            Sensitivity.parse(a.clearance)
            for g in a.allow:
                if self.tools and g.tool not in self.tools:
                    raise ValueError(f"agent {name!r} grants unknown tool {g.tool!r}")
                spec = self.tools.get(g.tool)
                clearance = Sensitivity.parse(g.max_sensitivity or a.clearance)
                if spec is not None and Sensitivity.parse(spec.sensitivity) > clearance:
                    raise ValueError(
                        f"agent {name!r} is granted {g.tool!r} ({spec.sensitivity}) above its clearance "
                        f"({clearance.name}); the grant could never be used. Set max_sensitivity on the grant "
                        f"or lower the tool's sensitivity."
                    )
        t = self.thresholds
        if not (0 < t.monitor < t.step_up < t.block <= 1):
            raise ValueError("thresholds must satisfy 0 < monitor < step_up < block <= 1")
        return self
