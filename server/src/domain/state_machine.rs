use crate::{
    error::{ApiError, ApiResult},
    models::{DerivedReadiness, GoalStatus, MethodStatus},
};

/// Validates explicit goal lifecycle transitions.
/// Note: `Draft -> Active` must additionally pass the publish-strict DB guard.
pub fn validate_goal_transition(from: GoalStatus, to: GoalStatus) -> ApiResult<()> {
    if from == to {
        return Ok(());
    }
    let allowed = matches!(
        (from, to),
        (GoalStatus::Draft, GoalStatus::Active | GoalStatus::Archived)
            | (
                GoalStatus::Active,
                GoalStatus::Paused
                    | GoalStatus::Completed
                    | GoalStatus::Hibernated
                    | GoalStatus::Archived
            )
            | (
                GoalStatus::Paused,
                GoalStatus::Active | GoalStatus::Archived
            )
            | (
                GoalStatus::Completed,
                GoalStatus::Active | GoalStatus::Archived
            )
            | (
                GoalStatus::Hibernated,
                GoalStatus::Active | GoalStatus::Archived
            )
            | (GoalStatus::Archived, GoalStatus::Draft | GoalStatus::Active)
    );
    if allowed {
        Ok(())
    } else {
        Err(ApiError::conflict(
            "INVALID_STATE_TRANSITION",
            format!("Cannot transition goal from '{from:?}' to '{to:?}'"),
        ))
    }
}

pub fn validate_method_transition(from: MethodStatus, to: MethodStatus) -> ApiResult<()> {
    if from == to {
        return Ok(());
    }
    let allowed = matches!(
        (from, to),
        (
            MethodStatus::ProposedAlt,
            MethodStatus::ActiveRequired | MethodStatus::Dropped | MethodStatus::Superseded
        ) | (
            MethodStatus::ActiveRequired,
            MethodStatus::Completed
                | MethodStatus::Superseded
                | MethodStatus::Dropped
                | MethodStatus::ProposedAlt
        ) | (
            MethodStatus::Completed,
            MethodStatus::ActiveRequired | MethodStatus::Superseded
        ) | (
            MethodStatus::Superseded | MethodStatus::Dropped,
            MethodStatus::ProposedAlt | MethodStatus::ActiveRequired
        )
    );
    if allowed {
        Ok(())
    } else {
        Err(ApiError::conflict(
            "INVALID_STATE_TRANSITION",
            format!("Cannot transition method from '{from:?}' to '{to:?}'"),
        ))
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ReadinessInput {
    pub status: GoalStatus,
    pub has_blocking_objection: bool,
    pub has_blocked_upstream: bool,
    pub has_missing_unproduced_input: bool,
}

/// Deterministic 6-tier derived readiness precedence (highest first):
///  1. Completed / Archived -> Done
///  2. Paused / Hibernated  -> Paused
///  3. Open paramount_blocking objection -> ObjectionHeld
///  4. Any upstream goal not Done (or produced resource <> Available) -> BlockedUpstream
///  5. Any unproduced required resource <> Available -> NeedsInputs
///  6. Otherwise -> Ready
pub fn compute_goal_readiness(input: ReadinessInput) -> DerivedReadiness {
    match input.status {
        GoalStatus::Completed | GoalStatus::Archived => return DerivedReadiness::Done,
        GoalStatus::Paused | GoalStatus::Hibernated => return DerivedReadiness::Paused,
        GoalStatus::Draft | GoalStatus::Active => {}
    }
    if input.has_blocking_objection {
        return DerivedReadiness::ObjectionHeld;
    }
    if input.has_blocked_upstream {
        return DerivedReadiness::BlockedUpstream;
    }
    if input.has_missing_unproduced_input {
        return DerivedReadiness::NeedsInputs;
    }
    DerivedReadiness::Ready
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_precedence_matrix() {
        // Done beats everything
        assert_eq!(
            compute_goal_readiness(ReadinessInput {
                status: GoalStatus::Completed,
                has_blocking_objection: true,
                has_blocked_upstream: true,
                has_missing_unproduced_input: true,
            }),
            DerivedReadiness::Done
        );
        // Paused beats objection/upstream
        assert_eq!(
            compute_goal_readiness(ReadinessInput {
                status: GoalStatus::Paused,
                has_blocking_objection: true,
                has_blocked_upstream: true,
                has_missing_unproduced_input: true,
            }),
            DerivedReadiness::Paused
        );
        // Objection beats upstream/inputs
        assert_eq!(
            compute_goal_readiness(ReadinessInput {
                status: GoalStatus::Active,
                has_blocking_objection: true,
                has_blocked_upstream: true,
                has_missing_unproduced_input: true,
            }),
            DerivedReadiness::ObjectionHeld
        );
        // Upstream beats missing unproduced inputs
        assert_eq!(
            compute_goal_readiness(ReadinessInput {
                status: GoalStatus::Active,
                has_blocking_objection: false,
                has_blocked_upstream: true,
                has_missing_unproduced_input: true,
            }),
            DerivedReadiness::BlockedUpstream
        );
        // Missing unproduced inputs beats ready
        assert_eq!(
            compute_goal_readiness(ReadinessInput {
                status: GoalStatus::Active,
                has_blocking_objection: false,
                has_blocked_upstream: false,
                has_missing_unproduced_input: true,
            }),
            DerivedReadiness::NeedsInputs
        );
        // Otherwise ready (even when Draft — caller checks status for queue)
        assert_eq!(
            compute_goal_readiness(ReadinessInput {
                status: GoalStatus::Draft,
                has_blocking_objection: false,
                has_blocked_upstream: false,
                has_missing_unproduced_input: false,
            }),
            DerivedReadiness::Ready
        );
    }

    #[test]
    fn goal_transitions_reject_draft_directly_to_completed() {
        assert!(validate_goal_transition(GoalStatus::Draft, GoalStatus::Completed).is_err());
        assert!(validate_goal_transition(GoalStatus::Draft, GoalStatus::Active).is_ok());
        assert!(validate_goal_transition(GoalStatus::Active, GoalStatus::Completed).is_ok());
        assert!(validate_goal_transition(GoalStatus::Completed, GoalStatus::Active).is_ok());
    }
}
