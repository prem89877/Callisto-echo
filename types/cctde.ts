/** CCTDE contracts, mirroring backend/app/cctde/contracts.py. Server-produced; read-only in the UI. */

export type AgentFlow =
  | "returns_refunds_claims"
  | "autonomous_cancellation"
  | "flight_hotel_train"
  | "grocery_recording_ordering"
  | "government_utility_complaints_bills";

export type Provenance = "explicit" | "trusted_retrieved" | "inferred" | "unknown";

export type PlanStatus =
  | "ready_for_authorization"
  | "needs_clarification"
  | "verification_unavailable"
  | "nothing_to_do"
  | "rejected";

export type BookingOutcome =
  | "no_verified_booking"
  | "already_cancelled"
  | "one_active"
  | "multiple_active"
  | "status_unavailable";

export interface FieldValue {
  readonly name: string;
  readonly value: string;
  readonly provenance: Provenance;
  readonly evidence_ids: readonly string[];
}

export interface Subtask {
  readonly subtask_id: string;
  readonly description: string;
  readonly flow: AgentFlow;
  readonly action: string;
  readonly required_inputs: readonly string[];
  readonly depends_on: readonly string[];
  readonly condition: { readonly subtask_id: string; readonly outcome: string } | null;
  readonly expected_output: string;
  readonly preconditions: readonly string[];
  readonly verification_conditions: readonly string[];
  readonly risk_level: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  readonly risk_signals: readonly string[];
  readonly requires_human_approval: boolean;
  readonly side_effects: readonly string[];
  readonly failure_handling: string;
  readonly retry_eligible: boolean;
  readonly idempotency_key: string | null;
}

export interface TaskSpecification {
  readonly task_id: string;
  readonly status: PlanStatus;
  readonly intent: string;
  readonly language: string;
  readonly fields: readonly FieldValue[];
  readonly subtasks: readonly Subtask[];
  readonly missing: readonly string[];
  readonly questions: readonly string[];
  readonly booking_outcome: BookingOutcome | null;
  readonly findings: readonly string[];
}
