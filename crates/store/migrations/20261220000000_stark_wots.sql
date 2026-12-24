-- A use survives artifact reclamation. Freeze the entire signing transcript in one transaction.
CREATE TABLE stark_wots_use (
    network TEXT NOT NULL CHECK(network IN ('bitcoin','testnet4','signet','regtest')),
    graph_id BLOB NOT NULL CHECK(length(graph_id)=16),
    purpose TEXT NOT NULL CHECK(purpose IN ('commit_pubin','assert')),
    binding BLOB NOT NULL CHECK(length(binding)=32),
    key_id BLOB NOT NULL UNIQUE CHECK(length(key_id)=32),
    digest BLOB NOT NULL CHECK(length(digest)=32),
    PRIMARY KEY(network,graph_id,purpose)
);
CREATE TABLE stark_wots_state (
    key_id BLOB PRIMARY KEY NOT NULL REFERENCES stark_wots_use(key_id),
    frozen BLOB NOT NULL,
    shard_count INTEGER NOT NULL CHECK(shard_count>0),
    ready INTEGER NOT NULL DEFAULT 0 CHECK(ready IN (0,1))
);
CREATE TABLE stark_wots_shard (
    key_id BLOB NOT NULL REFERENCES stark_wots_state(key_id),
    part INTEGER NOT NULL,
    outpoint TEXT NOT NULL,
    witness BLOB NOT NULL,
    digest BLOB NOT NULL CHECK(length(digest)=32),
    confirmed INTEGER NOT NULL DEFAULT 0 CHECK(confirmed IN (0,1)),
    PRIMARY KEY(key_id,part),
    UNIQUE(key_id,outpoint)
);
CREATE TRIGGER stark_wots_use_immutable BEFORE UPDATE ON stark_wots_use
BEGIN SELECT RAISE(ABORT,'immutable WOTS key use'); END;
CREATE TRIGGER stark_wots_use_retain BEFORE DELETE ON stark_wots_use
BEGIN SELECT RAISE(ABORT,'permanent WOTS key use'); END;

-- Either branch can freeze first, but both must agree on the setup and public bytes.
CREATE TRIGGER stark_wots_binding BEFORE INSERT ON stark_wots_use
WHEN EXISTS (
    SELECT 1 FROM stark_wots_use
    WHERE network=NEW.network AND graph_id=NEW.graph_id AND binding<>NEW.binding
)
BEGIN SELECT RAISE(ABORT,'conflicting WOTS public input or manifest'); END;
