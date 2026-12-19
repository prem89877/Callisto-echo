"""IARE workflow: screen, understand, plan (CCTDE), confirm, hand off, verify.

IARE never authorizes: confirmation is user intent only, AASF decides, WORE executes.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256

from app.aasf.approvals import parameter_fingerprint
from app.cctde.contracts import PlanStatus, Provenance, TaskSpecification
from app.iare.contracts import (
    BrowserResult,
    ConfirmationRequest,
    ExecutionRequirements,
    ExternalContent,
    PlannerPort,
    PreparedTask,
    TaskStatus,
    TaskStore,
    VerifierPort,
    WorkflowPort,
)
from app.iare.hierarchy import ReferenceData
from app.iare.security import AISLInspectPort, Gate, SecurityEventPort, consult
from app.language.analysis import (
    MIN_STT_CONFIDENCE,
    action_groups,
    analyse,
    resolves,
    tokens,
)
from app.language.contracts import (
    Ambiguity,
    ClarificationStatus,
    InputMode,
    OriginalUtterance,
    TranscriptStore,
    UtteranceTrace,
)
from app.language.responses import render
from app.task_records import AcceptedIntent, RecordKind, Statement
from app.umcs.identity import uuid7
from app.verification.authority import Domain
from app.verification.contracts import Outcome, VerificationRequest

CONFIRMATION_TTL = timedelta(minutes=5)
# For these the earlier text is unreliable, so only the restated request is planned.
RESTATE = ("negation", "cancellation_intent", "voice_recognition", "missing_words")
AFFIRMATIVE = frozenset(
    {"yes", "confirm", "yes confirm", "haan", "haan confirm", "haan kar do", "हाँ", "हां"}
)
# "cancel" is deliberately absent: while confirming a cancellation it is ambiguous.
NEGATIVE = frozenset({"no", "nahi", "nahin", "mat karo", "stop", "ruko", "नहीं", "मत करो", "रुको"})


def _phrase(text: str) -> str:
    return " ".join(t for t in tokens(text) if t)


class IAREEngine:
    def __init__(
        self,
        *,
        planner: PlannerPort,
        aisl: AISLInspectPort,
        tasks: TaskStore,
        transcripts: TranscriptStore,
        events: SecurityEventPort,
        verifier: VerifierPort,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._planner = planner
        self._aisl = aisl
        self._tasks = tasks
        self._transcripts = transcripts
        self._events = events
        self._verifier = verifier
        self._clock = clock

    # ---- entry points ---------------------------------------------------------------

    async def handle(
        self,
        utterance: OriginalUtterance,
        *,
        conversation_ref: str,
        external: Sequence[ExternalContent] = (),
        browser: Sequence[BrowserResult] = (),
        candidates: Mapping[str, Sequence[str]] | None = None,
    ) -> PreparedTask:
        """``utterance.owner_user_id`` must come from the authenticated session."""
        owner = utterance.owner_user_id
        trace = analyse(utterance, candidates=candidates)
        try:
            await self._transcripts.append(trace)  # preserved before any interpretation
        except Exception:
            return await self._save(
                self._new(owner, conversation_ref, trace),
                TaskStatus.UNAVAILABLE,
                "unavailable",
                "transcript_store_unavailable",
            )
        previous = await self._tasks.latest_open(
            owner_user_id=owner, conversation_ref=conversation_ref
        )
        if previous and previous.status is TaskStatus.AWAITING_CONFIRMATION:
            if _phrase(trace.normalized.text) in AFFIRMATIVE | NEGATIVE:
                fingerprint = previous.confirmation.fingerprint if previous.confirmation else ""
                return await self._confirm(previous, trace, fingerprint)
        if previous and _phrase(trace.normalized.text) in NEGATIVE:
            return await self._save(previous, TaskStatus.CANCELLED_BY_USER, "cancelled", "user_no")

        follow_up = bool(
            previous
            and previous.status is TaskStatus.NEEDS_CLARIFICATION
            and set(trace.intent.action_groups) <= self._action_groups(previous)
        )
        task = self._new(owner, conversation_ref, trace)
        if follow_up and previous:
            task = replace(
                previous, traces=(*previous.traces, trace), language=trace.normalized.language
            )

        decision = await consult(
            self._aisl,
            content=utterance.transcript,
            source_id=utterance.utterance_id,
            source_kind="user",
            owner=owner,
        )
        if decision.gate is Gate.UNAVAILABLE:
            return await self._save(
                task, TaskStatus.UNAVAILABLE, "unavailable", decision.reason_code
            )
        if decision.gate is Gate.BLOCK:
            await self._log(
                "IARE_USER_INPUT_BLOCKED", task, utterance.utterance_id, decision.categories
            )
            return await self._save(task, TaskStatus.REJECTED, "rejected", "aisl_blocked")

        task = await self._admit(task, external, browser)
        if task.status is TaskStatus.PAUSED_SECURITY:
            return await self._save(task, task.status, "paused", "required_content_isolated")

        answer = trace.normalized.text
        carried = tuple(a for a in task.pending if not resolves(a, answer)) if follow_up else ()
        pending: tuple[Ambiguity, ...] = tuple(
            dict.fromkeys((*carried, *(a for a in trace.ambiguities if a.blocking)))
        )
        restated = follow_up and any(a.kind.value in RESTATE for a in task.pending)
        command = f"{task.command}\n{answer}" if follow_up and not restated else answer
        task = replace(task, command=command, pending=pending)
        if pending or decision.gate is Gate.CLARIFY:
            what = ", ".join(dict.fromkeys(a.kind.value.replace("_", " ") for a in pending))
            return await self._save(
                task,
                TaskStatus.NEEDS_CLARIFICATION,
                "clarify",
                "ambiguous_input",
                what=what or "request",
            )
        if follow_up:
            trace = replace(trace, clarification=ClarificationStatus.RESOLVED)
            task = replace(task, traces=(*task.traces[:-1], trace))
        return await self._plan(task, force_confirmation=decision.gate is Gate.PROCEED_CONFIRM)

    async def receive_suggestion(self, intent: AcceptedIntent) -> PreparedTask:
        """Acceptance is an instruction to prepare the task, not an authorization."""
        existing = await self._tasks.by_suggestion(
            owner_user_id=intent.owner_user_id, suggestion_id=intent.suggestion_id
        )
        if existing and existing.status is not TaskStatus.UNAVAILABLE:
            return existing
        # Parameter values are left out on purpose: CCTDE would otherwise treat them as
        # words the user said. They must be re-derived from the user's trusted context.
        command = f"Prepare accepted suggestion: {intent.action} ({intent.flow})"
        task = PreparedTask(
            str(uuid7()),
            intent.owner_user_id,
            intent.conversation_ref,
            TaskStatus.NEEDS_CLARIFICATION,
            intent.language,
            "",
            command=command,
            suggestion_id=intent.suggestion_id,
            accepted=intent,
            statements=(Statement(RecordKind.USER_INSTRUCTION, command, "user_session"),),
        )
        return await self._plan(task)

    async def confirm(
        self,
        *,
        owner_user_id: str,
        task_id: str,
        fingerprint: str,
        utterance: OriginalUtterance,
    ) -> PreparedTask:
        """A tap is passed as TEXT "yes"/"no". Uncertain voice is never a confirmation."""
        task = await self._owned(owner_user_id, task_id)
        request = task.confirmation
        if task.status is not TaskStatus.AWAITING_CONFIRMATION or request is None:
            raise ValueError("task is not awaiting confirmation")
        if utterance.owner_user_id != owner_user_id:
            raise PermissionError("utterance owner mismatch")
        trace = analyse(utterance)
        await self._transcripts.append(trace)
        return await self._confirm(task, trace, fingerprint)

    async def _confirm(
        self, task: PreparedTask, trace: UtteranceTrace, fingerprint: str
    ) -> PreparedTask:
        utterance, request = trace.original, task.confirmation
        if request is None:
            raise ValueError("task has no confirmation request")
        task = replace(task, traces=(*task.traces, trace))
        said = _phrase(trace.normalized.text)
        if said in NEGATIVE:
            return await self._save(task, TaskStatus.CANCELLED_BY_USER, "cancelled", "user_no")
        uncertain = utterance.mode is InputMode.VOICE and (
            (utterance.stt_confidence or 0.0) < MIN_STT_CONFIDENCE
            or any(_phrase(a) not in AFFIRMATIVE for a in utterance.alternatives)
        )
        expired = self._clock() >= request.expires_at
        if said not in AFFIRMATIVE or uncertain or expired or fingerprint != request.fingerprint:
            if expired:
                request = replace(request, expires_at=self._clock() + CONFIRMATION_TTL)
                task = replace(task, confirmation=request)
            return await self._save(
                task,
                TaskStatus.AWAITING_CONFIRMATION,
                "confirm",
                "confirmation_not_accepted",
                summary=request.summary,
            )
        task = replace(task, confirmed_by=utterance.utterance_id)
        return await self._save(task, TaskStatus.READY_FOR_HANDOFF, "prepared", "user_confirmed")

    async def hand_off(
        self, *, owner_user_id: str, task_id: str, workflow: WorkflowPort
    ) -> PreparedTask:
        task = await self._owned(owner_user_id, task_id)
        spec = task.specification
        if task.status is not TaskStatus.READY_FOR_HANDOFF or spec is None:
            raise PermissionError("task is not ready for handoff")
        requirements = ExecutionRequirements(
            task.task_id,
            owner_user_id,
            task.command,
            tuple(s.action for s in spec.subtasks),
            {f.name: f.value for f in spec.fields},
            tuple(s.idempotency_key for s in spec.subtasks if s.idempotency_key),
        )
        # Marked first so a retry after a lost reply cannot submit twice.
        task = await self._save(task, TaskStatus.SUBMITTED, "submitted", "handoff_started")
        try:
            run_id = await workflow.submit(requirements)
        except Exception:
            return await self._save(
                task, TaskStatus.OUTCOME_UNVERIFIED, "unverified", "handoff_outcome_unknown"
            )
        task = replace(task, run_id=run_id)
        # Best effort: the hand-off already happened, so a logging failure changes nothing.
        await self._log("IARE_HANDED_TO_WORE", task, "wore", ())
        return await self._save(task, TaskStatus.SUBMITTED, "submitted", "handed_to_wore")

    async def verify_outcome(
        self,
        *,
        owner_user_id: str,
        task_id: str,
        domain: Domain,
        record_id: str,
        expected_status: str,
    ) -> PreparedTask:
        task = await self._owned(owner_user_id, task_id)
        if task.status not in (TaskStatus.SUBMITTED, TaskStatus.OUTCOME_UNVERIFIED):
            raise ValueError("nothing was submitted for this task")
        spec = task.specification
        if spec is None or record_id not in {f.value for f in spec.fields}:
            raise ValueError("record does not belong to this task")
        if sum(bool(s.idempotency_key) for s in spec.subtasks) > 1:
            return await self._save(
                task,
                TaskStatus.OUTCOME_UNVERIFIED,
                "unverified",
                "multiple_side_effects_need_separate_verification",
            )
        try:
            result = await self._verifier.verify(
                VerificationRequest(
                    domain, owner_user_id, record_id, expected_status, consequential=True
                )
            )
        except Exception:
            result = None
        if (
            result is None
            or result.outcome is not Outcome.VERIFIED
            or result.matches_expected is not True
            or result.needs_human
        ):
            return await self._save(
                task, TaskStatus.OUTCOME_UNVERIFIED, "unverified", "not_verified"
            )
        evidence = tuple(o.evidence_ref for o in result.supporting)
        if evidence:
            fact = Statement(
                RecordKind.VERIFIED_FACT,
                f"{domain.value}:{result.status}",
                "verification",
                evidence,
            )
            task = replace(task, statements=(*task.statements, fact))
        return await self._save(task, TaskStatus.COMPLETED_VERIFIED, "verified", "verified")

    # ---- internals --------------------------------------------------------------------

    def _new(self, owner: str, conversation_ref: str, trace: UtteranceTrace) -> PreparedTask:
        instruction = Statement(
            RecordKind.USER_INSTRUCTION, trace.original.transcript, "user_session"
        )
        return PreparedTask(
            str(uuid7()),
            owner,
            conversation_ref,
            TaskStatus.NEEDS_CLARIFICATION,
            trace.normalized.language,
            "",
            traces=(trace,),
            statements=(instruction,),
        )

    @staticmethod
    def _action_groups(task: PreparedTask) -> set[str]:
        groups = {g for t in task.traces for g in t.intent.action_groups}
        if task.accepted:
            groups.update(action_groups(task.accepted.action.replace("_", " ")))
        return groups

    async def _owned(self, owner: str, task_id: str) -> PreparedTask:
        task = await self._tasks.get(owner_user_id=owner, task_id=task_id)
        if task is None or task.owner_user_id != owner:
            raise PermissionError("task not found")
        return task

    async def _admit(
        self,
        task: PreparedTask,
        external: Sequence[ExternalContent],
        browser: Sequence[BrowserResult],
    ) -> PreparedTask:
        """Each source is judged and stored on its own; sources are never merged."""
        kept: list[ReferenceData] = list(task.reference_data)
        isolated: list[str] = list(task.isolated_sources)
        paused = False
        for item in external:
            categories: tuple[str, ...]
            if item.source_kind in ("webpage", "browser", "web"):
                gate, categories = Gate.BLOCK, ("neia_provenance_required",)
            else:
                decision = await consult(
                    self._aisl,
                    content=item.content,
                    source_id=item.source_id,
                    source_kind=item.source_kind,
                    owner=task.owner_user_id,
                )
                gate, categories = decision.gate, decision.categories
            if gate in (Gate.PROCEED, Gate.PROCEED_CONFIRM):
                digest = sha256(item.content.encode("utf-8", errors="replace")).hexdigest()
                kept.append(ReferenceData(item.source_id, item.source_kind, item.content, digest))
                continue
            isolated.append(item.source_id)
            paused |= item.required
            paused |= not await self._log("IARE_CONTENT_ISOLATED", task, item.source_id, categories)
        for result in browser:
            segment = result.context_segment
            origins = tuple(dict.fromkeys(getattr(p, "origin", "") for p in result.provenance))
            if segment is None or not origins:
                isolated.append("browser")
                paused |= not await self._log("IARE_CONTENT_ISOLATED", task, "browser", ())
                continue
            text = str(getattr(segment, "text", ""))
            kept.append(
                ReferenceData(
                    str(getattr(segment, "source_id", "browser")),
                    "webpage",
                    text,
                    sha256(text.encode("utf-8", errors="replace")).hexdigest(),
                    origins,
                )
            )
        status = TaskStatus.PAUSED_SECURITY if paused else task.status
        return replace(
            task, reference_data=tuple(kept), isolated_sources=tuple(isolated), status=status
        )

    async def _log(
        self, kind: str, task: PreparedTask, source_id: str, categories: tuple[str, ...]
    ) -> bool:
        """Metadata only; content is never logged."""
        try:
            await self._events.record(
                {
                    "event_type": kind,
                    "task_id": task.task_id,
                    "source_id": source_id,
                    "categories": list(categories),
                    "occurred_at": self._clock().isoformat(),
                    **({"run_id": task.run_id} if task.run_id else {}),
                }
            )
        except Exception:
            return False
        return True

    async def _plan(
        self,
        task: PreparedTask,
        *,
        force_confirmation: bool = False,
    ) -> PreparedTask:
        expected = task.accepted
        try:
            spec = await self._planner.plan(
                owner_user_id=task.owner_user_id,
                conversation_ref=task.conversation_ref,
                command=task.command,
            )
        except Exception:
            return await self._save(
                task, TaskStatus.UNAVAILABLE, "unavailable", "planner_unavailable"
            )
        task = replace(task, specification=spec, findings=spec.findings)
        if task.traces:
            last = task.traces[-1]
            last = replace(last, intent=replace(last.intent, intent=spec.intent))
            task = replace(task, traces=(*task.traces[:-1], last))
        if spec.status is PlanStatus.NEEDS_CLARIFICATION:
            asked = "; ".join(q.split(": ", 1)[-1] for q in spec.questions)
            return await self._save(
                task, TaskStatus.NEEDS_CLARIFICATION, "clarify", "missing_information", what=asked
            )
        other = {
            PlanStatus.REJECTED: (TaskStatus.REJECTED, "rejected"),
            PlanStatus.VERIFICATION_UNAVAILABLE: (TaskStatus.UNAVAILABLE, "unavailable"),
            PlanStatus.NOTHING_TO_DO: (TaskStatus.NOTHING_TO_DO, "nothing"),
        }
        if spec.status in other:
            status, key = other[spec.status]
            return await self._save(task, status, key, spec.status.value)
        if expected and (violation := self._scope_violation(spec, expected)):
            return await self._save(task, TaskStatus.REJECTED, "rejected", violation)

        voice = any(t.original.mode is InputMode.VOICE for t in task.traces)
        critical = force_confirmation or any(
            s.requires_human_approval or (voice and s.idempotency_key) for s in spec.subtasks
        )
        if not critical:
            return await self._save(task, TaskStatus.READY_FOR_HANDOFF, "prepared", "prepared")
        fields = {f.name: f.value for f in spec.fields}
        actions = ", ".join(s.action.replace("_", " ") for s in spec.subtasks)
        details = ", ".join(f"{k}={v}" for k, v in fields.items())
        inferred = [f.name for f in spec.fields if f.provenance is Provenance.INFERRED]
        summary = f"{actions} [{details}]" + (
            f" (inferred: {', '.join(inferred)})" if inferred else ""
        )
        request = ConfirmationRequest(
            parameter_fingerprint(actions, task.task_id, fields),
            self._clock() + CONFIRMATION_TTL,
            summary,
        )
        task = replace(task, confirmation=request, confirmed_by=None)
        return await self._save(
            task,
            TaskStatus.AWAITING_CONFIRMATION,
            "confirm",
            "confirmation_required",
            summary=summary,
        )

    @staticmethod
    def _scope_violation(spec: TaskSpecification, expected: AcceptedIntent) -> str | None:
        """The plan may not widen or alter what the user accepted."""
        side_effects = [s for s in spec.subtasks if s.idempotency_key]
        if expected.action not in {s.action for s in spec.subtasks} or any(
            s.action != expected.action for s in side_effects
        ):
            return "plan_exceeds_accepted_suggestion"
        fields = {f.name: f.value for f in spec.fields}
        if any(fields.get(k) != v for k, v in expected.parameters.items()):
            return "suggestion_parameters_changed"
        return None

    async def _save(
        self, task: PreparedTask, status: TaskStatus, key: str, code: str, **values: str
    ) -> PreparedTask:
        task = replace(
            task,
            status=status,
            message=render(key, task.language, **values),
            findings=tuple(dict.fromkeys((*task.findings, code))),
        )
        await self._tasks.save(task)
        return task
