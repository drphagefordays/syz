use crate::{
    error::{ApiError, ApiResult},
    models::MemberRole,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permission {
    ViewSpace,
    ManageInvites,
    ApproveMembers,
    RemoveMembers,
    RotateKeys,
    CastStewardQuorum,
    EditGraph,
    ClaimContribution,
    RaiseObjection,
    ExportSpace,
}

pub fn has_permission(role: MemberRole, perm: Permission) -> bool {
    match perm {
        Permission::ViewSpace => true,
        Permission::ManageInvites
        | Permission::ApproveMembers
        | Permission::RemoveMembers
        | Permission::RotateKeys
        | Permission::CastStewardQuorum => role == MemberRole::Steward,
        Permission::ExportSpace => matches!(role, MemberRole::Steward | MemberRole::Coordinator),
        Permission::EditGraph | Permission::ClaimContribution | Permission::RaiseObjection => {
            matches!(
                role,
                MemberRole::Steward | MemberRole::Coordinator | MemberRole::Member
            )
        }
    }
}

pub fn require_permission(role: MemberRole, perm: Permission) -> ApiResult<()> {
    if has_permission(role, perm) {
        Ok(())
    } else {
        Err(ApiError::Forbidden(format!(
            "Role '{role:?}' lacks permission '{perm:?}'"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rbac_matrix_enforces_steward_and_observer_bounds() {
        assert!(has_permission(
            MemberRole::Steward,
            Permission::ManageInvites
        ));
        assert!(has_permission(
            MemberRole::Steward,
            Permission::CastStewardQuorum
        ));
        assert!(!has_permission(
            MemberRole::Coordinator,
            Permission::ManageInvites
        ));
        assert!(has_permission(
            MemberRole::Coordinator,
            Permission::ExportSpace
        ));
        assert!(has_permission(MemberRole::Member, Permission::EditGraph));
        assert!(!has_permission(MemberRole::Member, Permission::ExportSpace));
        assert!(has_permission(MemberRole::Observer, Permission::ViewSpace));
        assert!(!has_permission(MemberRole::Observer, Permission::EditGraph));
        assert!(!has_permission(
            MemberRole::Observer,
            Permission::ClaimContribution
        ));
    }
}
