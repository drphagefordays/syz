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
    /// Only space-visible descendants count towards `downstream_impact` (M11), so the
    /// stored number never reveals how many restricted goals hang below a node.
    pub is_space_visible: bool,
}

#[derive(Debug, Clone)]
pub struct SkeletonEdge {
    pub upstream_id: Uuid,
    pub downstream_id: Uuid,
    pub requires_resource_available: bool,
    pub resource_is_available: bool,
}

/// Acquires a transaction-scoped advisory lock serializing graph mutations, governance
/// and key rotation per space. 64-bit key (M9: `hashtext` is only 32 bits, so distinct
/// spaces collided after ~2^16 spaces by the birthday bound). Re-entrant within a tx.
pub async fn lock_space_graph(tx: &mut Transaction<'_, Postgres>, space_id: Uuid) -> ApiResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('syz-space:' || $1::text, 0))")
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
    ensure_publish_rules(tx, space_id, goal_id, false).await
}

/// Publish-strict rules (H14). `allow_completed_methods` is used when re-activating a
/// goal that was published before (Paused/Hibernated/Completed/Archived -> Active):
/// completed methods then count towards "has a method".
pub async fn ensure_publish_rules(
    tx: &mut Transaction<'_, Postgres>,
    space_id: Uuid,
    goal_id: Uuid,
    allow_completed_methods: bool,
) -> ApiResult<()> {
    let active_count: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*) FROM methods
        WHERE space_id = $1 AND goal_id = $2 AND deleted_at IS NULL
          AND (status = 'active_required' OR ($3 AND status = 'completed'))
        "#,
    )
    .bind(space_id)
    .bind(goal_id)
    .bind(allow_completed_methods)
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
    #[allow(clippy::type_complexity)]
    let node_rows: Vec<(Uuid, GoalStatus, bool, bool, DerivedReadiness, i32, bool)> =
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
                is_space_visible,
            )| {
                SkeletonNode {
                    goal_id,
                    status,
                    has_blocking_objection,
                    has_missing_unproduced_input,
                    current_readiness,
                    current_impact,
                    is_space_visible,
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

    // Descendant count per node by an O(V + E) traversal per node, reusing one
    // generation-stamped visited array (H11: no per-node HashSet, O(V) memory).
    let index: HashMap<Uuid, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.goal_id, i))
        .collect();
    let adjacency: Vec<Vec<usize>> = nodes
        .iter()
        .map(|n| {
            outgoing
                .get(&n.goal_id)
                .map(|c| c.iter().filter_map(|id| index.get(id).copied()).collect())
                .unwrap_or_default()
        })
        .collect();
    let mut stamp = vec![0u32; nodes.len()];
    let mut stack: Vec<usize> = Vec::new();
    let mut impact = vec![0i32; nodes.len()];
    for (start, slot) in impact.iter_mut().enumerate() {
        let gen = start as u32 + 1;
        stamp[start] = gen;
        stack.clear();
        stack.extend(adjacency[start].iter().copied());
        let mut count = 0i32;
        while let Some(v) = stack.pop() {
            if stamp[v] == gen {
                continue;
            }
            stamp[v] = gen;
            if nodes[v].is_space_visible {
                count += 1;
            }
            stack.extend(adjacency[v].iter().copied());
        }
        *slot = count;
    }

    nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.goal_id, (readiness_map[&n.goal_id], impact[i])))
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
            is_space_visible: true,
        }
    }

    #[test]
    fn impact_ignores_hidden_descendants() {
        let mut hidden = mk_node(2, GoalStatus::Active);
        hidden.is_space_visible = false;
        let nodes = vec![
            mk_node(1, GoalStatus::Active),
            hidden,
            mk_node(3, GoalStatus::Active),
        ];
        let edge = |a: u128, b: u128| SkeletonEdge {
            upstream_id: Uuid::from_u128(a),
            downstream_id: Uuid::from_u128(b),
            requires_resource_available: false,
            resource_is_available: false,
        };
        let res = compute_readiness_and_impact(&nodes, &[edge(1, 2), edge(2, 3)]);
        // 1 -> (hidden 2) -> 3: only node 3 counts.
        assert_eq!(res[&Uuid::from_u128(1)].1, 1);
        assert_eq!(res[&Uuid::from_u128(2)].1, 1);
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
