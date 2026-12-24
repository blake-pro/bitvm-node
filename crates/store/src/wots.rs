//! Durable, private one-time signing journal. No GC object cleanup touches these tables.
use crate::{FrozenWots, WotsPurpose, WotsScope, WotsShard, localdb::LocalDB};
use anyhow::{Context, Result, ensure};
use bitcoin::hashes::{Hash, HashEngine, sha256};
use sqlx::{Row, SqliteConnection};

impl WotsScope {
    fn purpose_name(self) -> &'static str {
        match self.purpose {
            WotsPurpose::CommitPubin => "commit_pubin",
            WotsPurpose::Assert => "assert",
        }
    }
    /// The journal's name for the network; the legacy testnet3 has none.
    fn network_name(self) -> Result<&'static str> {
        Ok(match self.network {
            bitcoin::Network::Bitcoin => "bitcoin",
            bitcoin::Network::Testnet4 => "testnet4",
            bitcoin::Network::Signet => "signet",
            bitcoin::Network::Regtest => "regtest",
            other => anyhow::bail!("no M=1 signing domain on {other}"),
        })
    }
    fn validate(self) -> Result<()> {
        self.network_name()?;
        ensure!(!self.graph.is_nil(), "invalid M=1 signing domain");
        Ok(())
    }
    /// Bind the key, scope, shard count and message in one irreversible record.
    fn digest(self, binding: &[u8; 32], bytes: &[u8], shards: u32) -> Result<[u8; 32]> {
        let mut h = sha256::Hash::engine();
        h.input(b"stark-wots/");
        h.input(self.network_name()?.as_bytes());
        h.input(b"/v1");
        h.input(self.graph.as_bytes());
        h.input(self.purpose_name().as_bytes());
        h.input(&self.key_id);
        h.input(binding);
        h.input(&shards.to_le_bytes());
        h.input(bytes);
        Ok(sha256::Hash::from_engine(h).to_byte_array())
    }
    async fn read(self, conn: &mut SqliteConnection) -> Result<FrozenWots> {
        self.validate()?;
        let row = sqlx::query(
            "SELECT u.digest, u.binding, s.frozen, s.shard_count, s.ready
             FROM stark_wots_use u JOIN stark_wots_state s USING(key_id)
             WHERE u.network=? AND u.graph_id=? AND u.purpose=? AND u.key_id=?",
        )
        .bind(self.network_name()?)
        .bind(self.graph)
        .bind(self.purpose_name())
        .bind(self.key_id.as_slice())
        .fetch_one(conn)
        .await
        .context("missing WOTS freeze or conflicting key")?;
        let binding: &[u8; 32] = row.try_get::<&[u8], _>("binding")?.try_into()?;
        let bytes: Vec<u8> = row.try_get("frozen")?;
        let shards: u32 = row.try_get("shard_count")?;
        ensure!(
            row.try_get::<Vec<u8>, _>("digest")? == self.digest(binding, &bytes, shards)?,
            "damaged signing record"
        );
        Ok(FrozenWots { bytes, shards, ready: row.try_get("ready")? })
    }
}

/// Protect the replay coordinates as well as the exact serialized witness.
fn shard_digest(key: &[u8; 32], part: u32, shard: &WotsShard) -> [u8; 32] {
    let mut h = sha256::Hash::engine();
    h.input(key);
    h.input(&part.to_le_bytes());
    h.input(&bitcoin::consensus::serialize(&shard.outpoint));
    h.input(&shard.witness);
    sha256::Hash::from_engine(h).to_byte_array()
}

impl LocalDB {
    /// Insert first, then compare inside the same SQLite write transaction.
    pub async fn freeze_wots(
        &self,
        scope: WotsScope,
        bytes: &[u8],
        shards: u32,
        binding: [u8; 32],
    ) -> Result<FrozenWots> {
        scope.validate()?;
        ensure!(shards > 0 && !bytes.is_empty(), "empty WOTS transcript");
        let mut tx = self.conn.begin().await?;
        let new = sqlx::query(
            "INSERT INTO stark_wots_use(network, graph_id, purpose, key_id, digest, binding)
             VALUES(?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(scope.network_name()?)
        .bind(scope.graph)
        .bind(scope.purpose_name())
        .bind(scope.key_id.as_slice())
        .bind(scope.digest(&binding, bytes, shards)?.as_slice())
        .bind(binding.as_slice())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if new == 1 {
            sqlx::query("INSERT INTO stark_wots_state(key_id,frozen,shard_count) VALUES(?,?,?)")
                .bind(scope.key_id.as_slice())
                .bind(bytes)
                .bind(shards)
                .execute(&mut *tx)
                .await?;
        }
        let stored = scope.read(&mut tx).await?;
        ensure!(stored.bytes == bytes && stored.shards == shards, "conflicting WOTS transcript");
        tx.commit().await?;
        Ok(stored)
    }

    /// A tombstone also counts as used, even if the private record is missing.
    pub async fn wots_used(&self, scope: WotsScope) -> Result<bool> {
        scope.validate()?;
        Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM stark_wots_use WHERE graph_id=? AND purpose=? OR key_id=?)")
            .bind(scope.graph).bind(scope.purpose_name()).bind(scope.key_id.as_slice()).fetch_one(&self.conn).await?)
    }

    /// Missing or corrupt state is an error, never permission to issue a new signature.
    pub async fn frozen_wots(&self, scope: WotsScope) -> Result<FrozenWots> {
        scope.read(&mut *self.conn.acquire().await?).await
    }

    /// Publishability starts only after the entire set has committed.
    pub async fn persist_wots(
        &self,
        scope: WotsScope,
        bytes: &[u8],
        shards: &[WotsShard],
    ) -> Result<()> {
        scope.validate()?;
        let mut tx = self.conn.begin_with("BEGIN IMMEDIATE").await?;
        let stored = scope.read(&mut tx).await?;
        ensure!(
            stored.bytes == bytes && stored.shards as usize == shards.len(),
            "wrong signing transcript"
        );
        if stored.ready {
            let existing = read_shards(&mut tx, scope, &stored).await?;
            ensure!(
                existing
                    .iter()
                    .zip(shards)
                    .all(|(a, b)| a.witness == b.witness && a.outpoint == b.outpoint),
                "conflicting WOTS witness"
            );
        } else {
            for (i, shard) in shards.iter().enumerate() {
                ensure!(!shard.witness.is_empty() && !shard.confirmed, "invalid new shard");
                sqlx::query(
                    "INSERT INTO stark_wots_shard(key_id, part, outpoint, witness, digest)
                     VALUES(?, ?, ?, ?, ?)",
                )
                .bind(scope.key_id.as_slice())
                .bind(i as i64)
                .bind(shard.outpoint.to_string())
                .bind(&shard.witness)
                .bind(shard_digest(&scope.key_id, i as u32, shard).as_slice())
                .execute(&mut *tx)
                .await?;
            }
            sqlx::query("UPDATE stark_wots_state SET ready=1 WHERE key_id=?")
                .bind(scope.key_id.as_slice())
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Reconcile the exact frozen outpoints against a fresh chain snapshot, including reorgs.
    pub async fn reconcile_wots(
        &self,
        scope: WotsScope,
        confirmed: &std::collections::HashSet<bitcoin::OutPoint>,
    ) -> Result<Vec<WotsShard>> {
        let mut tx = self.conn.begin_with("BEGIN IMMEDIATE").await?;
        let stored = scope.read(&mut tx).await?;
        let mut shards = read_shards(&mut tx, scope, &stored).await?;
        for (i, shard) in shards.iter_mut().enumerate() {
            let current = confirmed.contains(&shard.outpoint);
            if current != shard.confirmed {
                sqlx::query("UPDATE stark_wots_shard SET confirmed=? WHERE key_id=? AND part=?")
                    .bind(current)
                    .bind(scope.key_id.as_slice())
                    .bind(i as i64)
                    .execute(&mut *tx)
                    .await?;
                shard.confirmed = current;
            }
        }
        tx.commit().await?;
        Ok(shards)
    }
}

/// Validate the whole sequence before returning even one shard.
async fn read_shards(
    conn: &mut SqliteConnection,
    scope: WotsScope,
    state: &FrozenWots,
) -> Result<Vec<WotsShard>> {
    ensure!(state.ready, "witnesses not committed");
    let rows = sqlx::query(
        "SELECT part, outpoint, witness, digest, confirmed
         FROM stark_wots_shard WHERE key_id=? ORDER BY part",
    )
    .bind(scope.key_id.as_slice())
    .fetch_all(conn)
    .await?;
    ensure!(rows.len() == state.shards as usize, "incomplete WOTS journal");
    let mut shards = Vec::with_capacity(rows.len());
    for (i, row) in rows.into_iter().enumerate() {
        let shard = WotsShard {
            outpoint: row.try_get::<String, _>("outpoint")?.parse()?,
            witness: row.try_get("witness")?,
            confirmed: row.try_get("confirmed")?,
        };
        ensure!(
            row.try_get::<i64, _>("part")? == i as i64
                && row.try_get::<Vec<u8>, _>("digest")?
                    == shard_digest(&scope.key_id, i as u32, &shard),
            "damaged WOTS shard"
        );
        shards.push(shard);
    }
    Ok(shards)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::create_local_db;
    use bitcoin::{Network, OutPoint, Txid};
    use uuid::Uuid;

    fn scope() -> WotsScope {
        WotsScope {
            network: Network::Regtest,
            graph: Uuid::from_u128(1),
            purpose: WotsPurpose::Assert,
            key_id: [4; 32],
        }
    }

    #[tokio::test]
    async fn concurrent_freeze_restart_partial_reorg_and_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = format!("sqlite:{}?mode=rwc", dir.path().join("private.db").display());
        let db = create_local_db(&path).await;
        let k = scope();
        let (a, b) = tokio::join!(
            db.freeze_wots(k, b"proof1", 3, [5; 32]),
            db.freeze_wots(k, b"proof2", 3, [5; 32])
        );
        assert_ne!(a.is_ok(), b.is_ok());
        let first = a.or(b).unwrap().bytes;
        // A key frozen on one network is spent on every network.
        assert!(
            db.freeze_wots(WotsScope { network: Network::Bitcoin, ..k }, &first, 3, [5; 32])
                .await
                .is_err()
        );
        // Another key on another supported network is its own domain; testnet3 has none.
        let elsewhere = WotsScope { network: Network::Testnet4, key_id: [8; 32], ..k };
        assert_eq!(db.freeze_wots(elsewhere, &first, 3, [5; 32]).await.unwrap().bytes, first);
        assert_ne!(k.digest(&[5; 32], &first, 3).unwrap(), {
            WotsScope { network: Network::Testnet4, ..k }.digest(&[5; 32], &first, 3).unwrap()
        });
        let legacy = WotsScope { network: Network::Testnet, key_id: [7; 32], ..k };
        assert!(db.freeze_wots(legacy, &first, 3, [5; 32]).await.is_err());
        assert!(
            db.freeze_wots(WotsScope { graph: Uuid::from_u128(2), ..k }, &first, 3, [5; 32])
                .await
                .is_err()
        );
        let other = WotsScope { purpose: WotsPurpose::CommitPubin, key_id: [9; 32], ..k };
        assert!(db.freeze_wots(other, b"commit", 1, [6; 32]).await.is_err());
        db.freeze_wots(other, b"commit", 1, [5; 32]).await.unwrap();
        assert!(db.reconcile_wots(k, &Default::default()).await.is_err());
        db.conn.close().await;
        let db = create_local_db(&path).await;
        assert_eq!(db.frozen_wots(k).await.unwrap().bytes, first);
        let mut shards: Vec<_> = (0..3)
            .map(|i| WotsShard {
                outpoint: OutPoint::new(Txid::all_zeros(), i),
                witness: vec![i as u8; 20],
                confirmed: false,
            })
            .collect();
        db.persist_wots(k, &first, &shards).await.unwrap();
        db.conn.close().await;
        let db = create_local_db(&path).await;
        let partial = db.reconcile_wots(k, &[shards[1].outpoint].into()).await.unwrap();
        assert_eq!(partial.iter().map(|s| s.confirmed).collect::<Vec<_>>(), [false, true, false]);
        let replay = db.reconcile_wots(k, &Default::default()).await.unwrap();
        assert!(replay == shards);
        shards[1].witness[0] ^= 1;
        assert!(db.persist_wots(k, &first, &shards).await.is_err());
        sqlx::query("UPDATE stark_wots_shard SET witness=X'00' WHERE part=1")
            .execute(&db.conn)
            .await
            .unwrap();
        assert!(db.reconcile_wots(k, &Default::default()).await.is_err());
        sqlx::query("DELETE FROM stark_wots_shard").execute(&db.conn).await.unwrap();
        assert!(db.persist_wots(k, &first, &shards).await.is_err());
        sqlx::query("DELETE FROM stark_wots_state").execute(&db.conn).await.unwrap();
        assert!(db.freeze_wots(k, &first, 3, [5; 32]).await.is_err());
        assert!(sqlx::query("DELETE FROM stark_wots_use").execute(&db.conn).await.is_err());
    }
}
