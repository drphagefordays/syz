use std::collections::{HashMap, HashSet, VecDeque};

use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    domain::state_machine::{compute_goal_readiness, ReadinessInput},
    error::{ApiError, ApiResult},
    models::{DerivedReadiness, GoalStatus},
};

#[derive(Debug, Clone)]
pub struct SkeletonNode {
    pub goal_id: Uuid,
    pub status: GoalStatus,
    pub has_blocking_objection: bool,
    pub has_missing_unproduced_input: bool,
    pub current_readiness: DerivedReadiness,
    pub current_impact: i32,
}

#[derive(Debug, Clone)]
pub struct SkeletonEdge {
    pub upstream_id: Uuid,
    pub downstream_id: Uuid,
    pub requires_resource_available: bool,
    pub resource_is_available: bool,
}

/// Acquires a transaction-scoped advisory lock serializing graph mutations per space.
pub async fn lock_space_graph(tx: &mut Transaction<'_, Postgres>, space_id: Uuid) -> ApiResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1::text))")
        .bind(space_id.to_string())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Generic non-oracle unified cycle check across goal_edges AND produced resources.
pub async fn ensure_no_cycle(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    upstream_id: Uuid,
    downstream_id: Uuid,
) -> ApiResult<()> {
    let cycles: bool = sqlx::query_scalar("SELECT syz_would_create_cycle($1, $2, $3)")
        .bind(space_id)
        .bind(upstream_id)
        .bind(downstream_id)
        .fetch_one(&mut **tx)
        .await?;
    if cycles {
        return Err(ApiError::conflict(
            "CYCLIC_DEPENDENCY",
            "Cannot add link because it would form a circular dependency",
        ));
    }
    Ok(())
}

/// Verifies publish-strict rule:
///  - Goal has >= 1 non-deleted active_required method
///  - Every non-deleted active_required method has no_resource_needed = true
///    OR >= 1 non-deleted linked resource
pub async fn ensure_publish_strict(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    goal_id: Uuid,
) -> ApiResult<()> {
    let active_count: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*) FROM methods
        WHERE space_id = $1 AND goal_id = $2
          AND status = 'active_required' AND deleted_at IS NULL
        "#,
    )
    .bind(space_id)
    .bind(goal_id)
    .fetch_one(&mut **tx)
    .await?;

    if active_count == 0 {
        return Err(ApiError::conflict(
            "PUBLISH_REQUIRES_METHOD",
            "Publishing to Executing requires at least one active BY method",
        ));
    }

    let missing_using: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*) FROM methods m
        WHERE m.space_id = $1 AND m.goal_id = $2
          AND m.status = 'active_required' AND m.deleted_at IS NULL
          AND m.no_resource_needed = false
          AND NOT EXISTS (
            SELECT 1 FROM method_resource_requirements mrr
            JOIN resources r ON r.id = mrr.resource_id
            WHERE mrr.method_id = m.id AND r.deleted_at IS NULL
          )
        "#,
    )
    .bind(space_id)
    .bind(goal_id)
    .fetch_one(&mut **tx)
    .await?;

    if missing_using > 0 {
        return Err(ApiError::conflict(
            "PUBLISH_REQUIRES_USING",
            "Every active BY method needs at least one USING resource or 'No resource needed' checked",
        ));
    }

    Ok(())
}

/// Recomputes `derived_readiness` and `downstream_impact` for all non-deleted goals
/// in a space using Kahn topological ordering across the unified blocking DAG.
pub async fn recompute_space_readiness(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
) -> ApiResult<()> {
    let node_rows: Vec<(Uuid, GoalStatus, bool, bool, DerivedReadiness, i32)> =
        sqlx::query_as("SELECT * FROM syz_load_readiness_nodes($1)")
            .bind(space_id)
            .fetch_all(&mut **tx)
            .await?;

    if node_rows.is_empty() {
        return Ok(());
    }

    let edge_rows: Vec<(Uuid, Uuid, bool, bool)> =
        sqlx::query_as("SELECT * FROM syz_load_readiness_edges($1)")
            .bind(space_id)
            .fetch_all(&mut **tx)
            .await?;

    let nodes: Vec<SkeletonNode> = node_rows
        .into_iter()
        .map(
            |(
                goal_id,
                status,
                has_blocking_objection,
                has_missing_unproduced_input,
                current_readiness,
                current_impact,
            )| {
                SkeletonNode {
                    goal_id,
                    status,
                    has_blocking_objection,
                    has_missing_unproduced_input,
                    current_readiness,
                    current_impact,
                }
            },
        )
        .collect();

    let edges: Vec<SkeletonEdge> = edge_rows
        .into_iter()
        .map(
            |(upstream_id, downstream_id, requires_resource_available, resource_is_available)| {
                SkeletonEdge {
                    upstream_id,
                    downstream_id,
                    requires_resource_available,
                    resource_is_available,
                }
            },
        )
        .collect();

    let computed = compute_readiness_and_impact(&nodes, &edges);

    let mut ids = Vec::new();
    let mut readiness = Vec::new();
    let mut impacts = Vec::new();
    for node in &nodes {
        if let Some(&(r, imp)) = computed.get(&node.goal_id) {
            if r != node.current_readiness || imp != node.current_impact {
                ids.push(node.goal_id);
                readiness.push(r);
                impacts.push(imp);
            }
        }
    }

    if !ids.is_empty() {
        sqlx::query("SELECT syz_apply_readiness_updates($1, $2, $3, $4)")
            .bind(space_id)
            .bind(&ids)
            .bind(&readiness)
            .bind(&impacts)
            .execute(&mut **tx)
            .await?;
    }

    Ok(())
}

/// Pure function computing `(DerivedReadiness, downstream_impact)` for every node.
/// Uses Kahn's topological sort and deduplicated descendant sets (safe on diamond DAGs).
pub fn compute_readiness_and_impact(
    nodes: &[SkeletonNode],
    edges: &[SkeletonEdge],
) -> HashMap<Uuid, (DerivedReadiness, i32)> {
    let mut node_map: HashMap<Uuid, &SkeletonNode> = HashMap::with_capacity(nodes.len());
    let mut indegree: HashMap<Uuid, usize> = HashMap::with_capacity(nodes.len());
    let mut outgoing: HashMap<Uuid, HashSet<Uuid>> = HashMap::with_capacity(nodes.len());
    let mut incoming_edges: HashMap<Uuid, Vec<&SkeletonEdge>> = HashMap::with_capacity(nodes.len());

    for n in nodes {
        node_map.insert(n.goal_id, n);
        indegree.insert(n.goal_id, 0);
        outgoing.insert(n.goal_id, HashSet::new());
        incoming_edges.insert(n.goal_id, Vec::new());
    }

    for e in edges {
        if !node_map.contains_key(&e.upstream_id) || !node_map.contains_key(&e.downstream_id) {
            continue;
        }
        incoming_edges.entry(e.downstream_id).or_default().push(e);
        let inserted = outgoing
            .entry(e.upstream_id)
            .or_default()
            .insert(e.downstream_id);
        if inserted {
            *indegree.entry(e.downstream_id).or_default() += 1;
        }
    }

    let mut queue: VecDeque<Uuid> = indegree
        .iter()
        .filter_map(|(&id, &deg)| if deg == 0 { Some(id) } else { None })
        .collect();

    let mut topo = Vec::with_capacity(nodes.len());
    while let Some(u) = queue.pop_front() {
        topo.push(u);
        if let Some(children) = outgoing.get(&u) {
            for &v in children {
                if let Some(deg) = indegree.get_mut(&v) {
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(v);
                    }
                }
            }
        }
    }

    // Fallback: if a corrupt historical cycle exists, append any unvisited nodes deterministically.
    if topo.len() < nodes.len() {
        let seen: HashSet<Uuid> = topo.iter().copied().collect();
        for n in nodes {
            if !seen.contains(&n.goal_id) {
                topo.push(n.goal_id);
            }
        }
    }

    // Forward pass: derived_readiness
    let mut readiness_map: HashMap<Uuid, DerivedReadiness> = HashMap::with_capacity(nodes.len());
    for &id in &topo {
        let node = node_map[&id];
        let mut has_blocked_upstream = false;
        if let Some(inc) = incoming_edges.get(&id) {
            for e in inc {
                let up_ready = readiness_map
                    .get(&e.upstream_id)
                    .copied()
                    .unwrap_or(DerivedReadiness::BlockedUpstream);
                let up_done = up_ready == DerivedReadiness::Done;
                let res_ok = !e.requires_resource_available || e.resource_is_available;
                if !up_done || !res_ok {
                    has_blocked_upstream = true;
                    break;
                }
            }
        }
        let r = compute_goal_readiness(ReadinessInput {
            status: node.status,
            has_blocking_objection: node.has_blocking_objection,
            has_blocked_upstream,
            has_missing_unproduced_input: node.has_missing_unproduced_input,
        });
        readiness_map.insert(id, r);
    }

    // Reverse pass: deduplicated descendant count (diamond DAGs don't double count)
    let mut descendants: HashMap<Uuid, HashSet<Uuid>> = HashMap::with_capacity(nodes.len());
    for &id in topo.iter().rev() {
        let mut set = HashSet::new();
        if let Some(children) = outgoing.get(&id) {
            for &child in children {
                set.insert(child);
                if let Some(child_desc) = descendants.get(&child) {
                    set.extend(child_desc.iter().copied());
                }
            }
        }
        descendants.insert(id, set);
    }

    nodes
        .iter()
        .map(|n| {
            let r = readiness_map[&n.goal_id];
            let imp = descendants[&n.goal_id].len() as i32;
            (n.goal_id, (r, imp))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_node(id: u128, status: GoalStatus) -> SkeletonNode {
        SkeletonNode {
            goal_id: Uuid::from_u128(id),
            status,
            has_blocking_objection: false,
            has_missing_unproduced_input: false,
            current_readiness: DerivedReadiness::Ready,
            current_impact: 0,
        }
    }

    #[test]
    fn diamond_dag_propagates_readiness_and_deduplicates_impact() {
        // 1 -> 2, 1 -> 3, 2 -> 4, 3 -> 4 (diamond)
        let mut n1 = mk_node(1, GoalStatus::Active);
        n1.has_blocking_objection = true;
        let nodes = vec![
            n1,
            mk_node(2, GoalStatus::Active),
            mk_node(3, GoalStatus::Active),
            mk_node(4, GoalStatus::Active),
        ];
        let edges = vec![
            SkeletonEdge {
                upstream_id: Uuid::from_u128(1),
                downstream_id: Uuid::from_u128(2),
                requires_resource_available: false,
                resource_is_available: false,
            },
            SkeletonEdge {
                upstream_id: Uuid::from_u128(1),
                downstream_id: Uuid::from_u128(3),
                requires_resource_available: false,
                resource_is_available: false,
            },
            SkeletonEdge {
                upstream_id: Uuid::from_u128(2),
                downstream_id: Uuid::from_u128(4),
                requires_resource_available: false,
                resource_is_available: false,
            },
            SkeletonEdge {
                upstream_id: Uuid::from_u128(3),
                downstream_id: Uuid::from_u128(4),
                requires_resource_available: false,
                resource_is_available: false,
            },
        ];

        let res = compute_readiness_and_impact(&nodes, &edges);
        assert_eq!(
            res[&Uuid::from_u128(1)],
            (DerivedReadiness::ObjectionHeld, 3)
        ); // 2, 3, 4 (NOT 4!)
        assert_eq!(
            res[&Uuid::from_u128(2)],
            (DerivedReadiness::BlockedUpstream, 1)
        );
        assert_eq!(
            res[&Uuid::from_u128(3)],
            (DerivedReadiness::BlockedUpstream, 1)
        );
        assert_eq!(
            res[&Uuid::from_u128(4)],
            (DerivedReadiness::BlockedUpstream, 0)
        );
    }

    #[test]
    fn draft_upstream_blocks_active_downstream() {
        let nodes = vec![
            mk_node(1, GoalStatus::Draft),
            mk_node(2, GoalStatus::Active),
        ];
        let edges = vec![SkeletonEdge {
            upstream_id: Uuid::from_u128(1),
            downstream_id: Uuid::from_u128(2),
            requires_resource_available: false,
            resource_is_available: false,
        }];
        let res = compute_readiness_and_impact(&nodes, &edges);
        assert_eq!(res[&Uuid::from_u128(1)].0, DerivedReadiness::Ready);
        assert_eq!(
            res[&Uuid::from_u128(2)].0,
            DerivedReadiness::BlockedUpstream
        );
    }

    #[test]
    fn completed_producer_with_unavailable_resource_still_blocks() {
        let nodes = vec![
            mk_node(1, GoalStatus::Completed),
            mk_node(2, GoalStatus::Active),
        ];
        let edges = vec![SkeletonEdge {
            upstream_id: Uuid::from_u128(1),
            downstream_id: Uuid::from_u128(2),
            requires_resource_available: true,
            resource_is_available: false,
        }];
        let res = compute_readiness_and_impact(&nodes, &edges);
        assert_eq!(
            res[&Uuid::from_u128(2)].0,
            DerivedReadiness::BlockedUpstream
        );

        let edges_ok = vec![SkeletonEdge {
            upstream_id: Uuid::from_u128(1),
            downstream_id: Uuid::from_u128(2),
            requires_resource_available: true,
            resource_is_available: true,
        }];
        let res_ok = compute_readiness_and_impact(&nodes, &edges_ok);
        assert_eq!(res_ok[&Uuid::from_u128(2)].0, DerivedReadiness::Ready);
    }
}
