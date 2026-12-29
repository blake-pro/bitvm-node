//! Graph proposal and finalization identity checks.
use uuid::Uuid;

/// A graph-bearing message has two identity representations: its envelope and
/// the signed graph parameters. Never use one to read/write local state while
/// using the other to reconstruct or scan the graph.
pub(crate) fn message_identity_matches(
    message_kind: &str,
    message_instance_id: Uuid,
    message_graph_id: Uuid,
    message_graph_nonce: u64,
    graph_instance_id: Uuid,
    graph_graph_id: Uuid,
    graph_nonce: u64,
) -> bool {
    if message_instance_id == graph_instance_id
        && message_graph_id == graph_graph_id
        && message_graph_nonce == graph_nonce
    {
        return true;
    }

    tracing::warn!(
        "Ignore {message_kind}: message identity {message_instance_id}:{message_graph_id}:{message_graph_nonce:?} does not match graph parameters {graph_instance_id}:{graph_graph_id}:{graph_nonce}"
    );
    false
}
