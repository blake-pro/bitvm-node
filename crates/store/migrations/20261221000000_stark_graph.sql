-- Local candidates are never evidence of a confirmed spend.
CREATE TABLE disprove_candidate (
    graph_id BLOB NOT NULL REFERENCES graph(graph_id),
    txid TEXT NOT NULL,
    raw_tx BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (graph_id, txid)
);

CREATE TABLE stark_peer (
    graph_id BLOB PRIMARY KEY,
    instance_id BLOB NOT NULL,
    pubkey TEXT NOT NULL,
    peer_id TEXT NOT NULL
);
