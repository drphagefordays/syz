#![allow(clippy::type_complexity)]

pub mod activity;
pub mod approvals;
pub mod auth;
pub mod circles;
pub mod clone;
pub mod contributions;
pub mod edges;
pub mod goals;
pub mod graph;
pub mod health;
pub mod invites;
pub mod keys;
pub mod memberships;
pub mod methods;
pub mod objections;
pub mod resources;
pub mod spaces;
pub mod trash;

use axum::{
    middleware::from_fn_with_state,
    routing::{delete, get, patch, post, put},
    Router,
};

use crate::{db::AppState, middleware::rate_limit::limit_unauthenticated};

pub fn api_router(state: &AppState) -> Router<AppState> {
    // H8: endpoints reachable without a session (plus invite claiming, which
    // guesses tokens) are rate limited.
    let rate_limited = Router::new()
        .route("/auth/register/start", post(auth::register_start))
        .route("/auth/register/finish", post(auth::register_finish))
        .route("/auth/login/start", post(auth::login_start))
        .route("/auth/login/finish", post(auth::login_finish))
        .route("/invites/claim", post(invites::claim_invite))
        .route_layer(from_fn_with_state(state.clone(), limit_unauthenticated));

    Router::new()
        .merge(rate_limited)
        .route("/health", get(health::health))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::me))
        .route("/auth/keys/backup", post(auth::update_backups))
        // Spaces
        .route(
            "/spaces",
            get(spaces::list_my_spaces).post(spaces::create_space),
        )
        .route("/spaces/{space_id}", get(spaces::get_space))
        // Space-scoped invites
        .route(
            "/spaces/{space_id}/invites",
            get(invites::list_invites).post(invites::create_invite),
        )
        .route(
            "/spaces/{space_id}/invites/{invite_id}",
            delete(invites::revoke_invite),
        )
        // Memberships & steward approval
        .route(
            "/spaces/{space_id}/memberships",
            get(memberships::list_memberships),
        )
        .route(
            "/spaces/{space_id}/memberships/me/alias",
            patch(memberships::update_my_alias),
        )
        .route(
            "/spaces/{space_id}/memberships/{membership_id}/approve",
            post(memberships::approve_membership),
        )
        .route(
            "/spaces/{space_id}/memberships/{membership_id}/role",
            patch(memberships::update_role),
        )
        .route(
            "/spaces/{space_id}/memberships/{membership_id}",
            delete(memberships::revoke_membership),
        )
        // E2EE key envelopes & epoch rotation
        .route(
            "/spaces/{space_id}/keys/envelopes",
            get(keys::list_my_envelopes),
        )
        .route("/spaces/{space_id}/keys/rotate", post(keys::rotate_epoch))
        .route(
            "/spaces/{space_id}/keys/reencrypt-batch",
            post(keys::reencrypt_batch),
        )
        .route(
            "/spaces/{space_id}/keys/reencrypt-space",
            post(keys::reencrypt_space_and_prune),
        )
        // Unified 2-steward quorum approvals
        .route(
            "/spaces/{space_id}/approvals",
            get(approvals::list_approvals).post(approvals::cast_approval),
        )
        // Milestone M2: Goals (TO), Methods (BY), Resources (USING), DAG Edges
        .route(
            "/spaces/{space_id}/goals",
            get(goals::list_goals).post(goals::create_goal),
        )
        .route(
            "/spaces/{space_id}/goals/clone-batch",
            post(clone::clone_batch),
        )
        .route(
            "/spaces/{space_id}/goals/{goal_id}",
            get(goals::get_goal)
                .patch(goals::update_goal)
                .delete(goals::soft_delete_goal),
        )
        .route(
            "/spaces/{space_id}/goals/{goal_id}/shred",
            delete(goals::shred_goal),
        )
        .route(
            "/spaces/{space_id}/goals/{goal_id}/publish",
            post(goals::publish_goal),
        )
        .route(
            "/spaces/{space_id}/goals/{goal_id}/status",
            post(goals::transition_goal_status),
        )
        .route(
            "/spaces/{space_id}/goals/{goal_id}/upstream-skeleton",
            get(clone::get_upstream_skeleton),
        )
        .route(
            "/spaces/{space_id}/goals/{goal_id}/methods",
            get(methods::list_methods_for_goal).post(methods::create_method),
        )
        .route(
            "/spaces/{space_id}/methods/{method_id}",
            patch(methods::update_method).delete(methods::soft_delete_method),
        )
        .route(
            "/spaces/{space_id}/methods/{method_id}/shred",
            delete(methods::shred_method),
        )
        .route(
            "/spaces/{space_id}/methods/{method_id}/resources",
            post(methods::link_resource),
        )
        .route(
            "/spaces/{space_id}/methods/{method_id}/resources/{resource_id}",
            delete(methods::unlink_resource),
        )
        .route(
            "/spaces/{space_id}/methods/{method_id}/contributions",
            get(contributions::list_contributions_for_method),
        )
        .route(
            "/spaces/{space_id}/methods/{method_id}/contribution",
            put(contributions::upsert_contribution),
        )
        .route(
            "/spaces/{space_id}/resources",
            get(resources::list_resources).post(resources::create_resource),
        )
        .route(
            "/spaces/{space_id}/resources/{resource_id}",
            patch(resources::update_resource).delete(resources::soft_delete_resource),
        )
        .route(
            "/spaces/{space_id}/resources/{resource_id}/shred",
            delete(resources::shred_resource),
        )
        .route(
            "/spaces/{space_id}/resources/{resource_id}/share",
            post(resources::share_resource),
        )
        .route(
            "/spaces/{space_id}/resources/{resource_id}/promote-to-goal",
            post(resources::promote_to_goal),
        )
        .route(
            "/spaces/{space_id}/edges",
            get(edges::list_edges).post(edges::create_edge),
        )
        .route(
            "/spaces/{space_id}/edges/{edge_id}",
            delete(edges::delete_edge),
        )
        .route("/spaces/{space_id}/trash", get(trash::list_trash))
        .route(
            "/spaces/{space_id}/trash/{entity_type}/{entity_id}/restore",
            post(trash::restore_item),
        )
        .route(
            "/spaces/{space_id}/trash/{entity_type}/{entity_id}",
            delete(trash::purge_item),
        )
        .route("/spaces/{space_id}/activity", get(activity::list_activity))
        // Milestone M3: Circles, Anonymous Stubs Graph Snapshot & Objections
        .route("/spaces/{space_id}/graph", get(graph::get_space_graph))
        .route(
            "/spaces/{space_id}/circles",
            get(circles::list_circles).post(circles::create_circle),
        )
        .route(
            "/spaces/{space_id}/circles/{circle_id}/members",
            get(circles::list_circle_members).post(circles::add_circle_member),
        )
        .route(
            "/spaces/{space_id}/circles/{circle_id}/members/{membership_id}",
            delete(circles::remove_circle_member),
        )
        .route(
            "/spaces/{space_id}/goals/{goal_id}/visibility",
            post(circles::change_goal_visibility),
        )
        .route(
            "/spaces/{space_id}/objections",
            get(objections::list_objections).post(objections::create_objection),
        )
        .route(
            "/spaces/{space_id}/objections/{objection_id}",
            patch(objections::update_objection).delete(objections::soft_delete_objection),
        )
}
