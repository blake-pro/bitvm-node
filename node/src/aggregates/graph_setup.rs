//! Signed setup identity and verifier selection.
use crate::env::get_peer_id;
use crate::messages::{InitGraph, sign_init_graph};
use anyhow::{Context, Result, bail};
use bitcoin::{PublicKey, key::Keypair};
use bitvm_lib::types::BitvmGcCircuitData;
use libp2p::PeerId;
use std::str::FromStr;
use uuid::Uuid;

pub(crate) fn build_signed_init_graph(
    instance_id: Uuid,
    graph_id: Uuid,
    operator_keypair: &Keypair,
) -> Result<InitGraph> {
    let operator_peer_id = PeerId::from_str(&get_peer_id())
        .context("decode local operator peer id for InitGraph")?
        .to_bytes();
    Ok(sign_init_graph(instance_id, graph_id, operator_keypair, operator_peer_id))
}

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

pub(crate) fn find_verifier_index_by_pubkey(
    gc_data: &[BitvmGcCircuitData],
    verifier_pubkey: &PublicKey,
) -> Result<Option<usize>> {
    let matches = gc_data
        .iter()
        .enumerate()
        .filter_map(|(index, data)| (data.verifier_pubkey == *verifier_pubkey).then_some(index))
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [] => Ok(None),
        [index] => Ok(Some(*index)),
        _ => bail!("graph contains duplicate slots for verifier {verifier_pubkey}"),
    }
}
