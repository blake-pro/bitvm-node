use super::*;
use adapter::{Circuit, Operator, accept};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use std::io::Cursor;
use validity_proof::{GarblingValidityProof, M1, Manifest};

const NET: Option<&str> = Some("regtest");
fn key(i: u8) -> PublicKey {
    PublicKey::new(SecretKey::from_slice(&[i; 32]).unwrap().public_key(&Secp256k1::new()))
}
fn graph(id: u128, c: &Circuit) -> Graph {
    Graph::new(NET, Network::Regtest, Uuid::from_u128(id), key(1), c.id()).unwrap()
}
#[test]
fn requires_a_matching_explicit_network_and_valid_operator() {
    let named = [
        ("testnet4", Network::Testnet4),
        ("signet", Network::Signet),
        ("regtest", Network::Regtest),
    ];
    for (name, net) in named {
        require_network(Some(name), net).unwrap();
        // The configured network must be the graph's own.
        for other in [
            Network::Bitcoin,
            Network::Testnet,
            Network::Testnet4,
            Network::Signet,
            Network::Regtest,
        ] {
            assert_eq!(require_network(Some(name), other).is_ok(), other == net);
        }
    }
    for configured in [None, Some(""), Some("testnet"), Some("mainnet"), Some("other")] {
        assert!(require_network(configured, Network::Regtest).is_err());
    }
    // Mainnet needs the explicit override; node/src/env.rs tests the override itself.
    if std::env::var(ENV_ALLOW_MAINNET).is_err() {
        assert!(require_network(Some("bitcoin"), Network::Bitcoin).is_err());
    }
    let id = Uuid::from_u128(1);
    let graph = Graph::new(NET, Network::Regtest, id, key(1), [0; 32]).unwrap();
    assert!(Graph::new(NET, Network::Regtest, Uuid::nil(), key(1), [0; 32]).is_err());
    let uncompressed = PublicKey::new_uncompressed(key(1).inner);
    assert!(Graph::new(NET, Network::Regtest, id, uncompressed, [0; 32]).is_err());
    let mut encoded = serde_json::to_value(&graph).unwrap();
    assert!(encoded.get("verifier").is_none());
    encoded["verifier"] = serde_json::to_value(key(2)).unwrap();
    assert!(serde_json::from_value::<Graph>(encoded).is_err());
}

#[test]
fn public_only_evaluation_and_graph_binding() {
    let public = [23; 96];
    let c = Circuit::from_local_tape(&sample_tape(&public, true)).unwrap();
    let mut prior = None;
    for (id, valid) in [(1, true), (2, false), (3, false)] {
        let g = graph(id, &c);
        let op = Operator::derive(NET, &g, &[77; 32]).unwrap();
        let mut artifacts: [Vec<u8>; 3] = Default::default();
        let m = op.setup(NET, &c, artifacts.each_mut()).unwrap();
        let mut msg = c.encode(&sample_tape(&public, valid || id == 3), &public).unwrap();
        assert_eq!(msg[32], 0);
        let mut stacks = if id == 3 {
            msg[32] = 1;
            assert!(c.layout().check(&msg, &public).is_err());
            op.sign_assignment(&m, &msg).unwrap()
        } else {
            op.sign_frozen(NET, &m, &public, &msg).unwrap()
        };
        let json = serde_json::to_vec(&m).unwrap();
        assert!(json.len() < 4096);
        let m: Manifest = serde_json::from_slice(&json).unwrap();
        if let Some(old) = prior {
            assert!(m.statement.objects.iter().zip(old).all(|(a, b)| *a != b));
        }
        prior = Some(m.statement.objects);
        let verify = |data: &[Vec<u8>; 3], m: &Manifest| {
            accept(
                NET,
                &g,
                &c,
                m,
                m.commitment,
                m.statement.reject_hash,
                data.each_ref().map(Cursor::new),
            )
            .is_ok()
        };
        assert!(verify(&artifacts, &m));
        if id == 1 {
            use bitcoin::{
                Amount, OutPoint, Txid,
                hashes::Hash,
                secp256k1::{Keypair, SECP256K1},
            };
            use goat::{
                transactions::base::Input,
                wots::{Wots, Wots96},
            };
            let n = Keypair::from_secret_key(SECP256K1, &SecretKey::from_slice(&[3; 32]).unwrap());
            let accepted = accept(
                NET,
                &g,
                &c,
                &m,
                m.commitment,
                m.statement.reject_hash,
                artifacts.each_ref().map(Cursor::new),
            )
            .unwrap();
            let terms = publication::Terms {
                committee: n.x_only_public_key().0,
                towers: &[(key(4).inner.x_only_public_key().0, [5; 20])],
                guest: &Wots96::generate_public_key(&Wots96::generate_secret_key()),
                genesis: Txid::all_zeros(),
                gateway: [6; 20],
                locks: crate::timelocks::default_timelock_config(Network::Regtest),
            };
            let budget = publication::kickoff_budget(c.layout(), 1).unwrap();
            let parent = Input {
                outpoint: OutPoint::new(Txid::all_zeros(), 1),
                amount: Amount::from_sat(budget),
            };
            let publication = accepted.publication(NET, parent, &terms).unwrap();
            let reveal = &publication.reveals[0];
            // The shard script checks the Operator's key; the committee's must not open it.
            let signer =
                Keypair::from_secret_key(SECP256K1, &SecretKey::from_slice(&[1; 32]).unwrap());
            assert!(reveal.sign(&n).is_err());
            let signed = reveal.finalize(&reveal.sign(&signer).unwrap(), &stacks).unwrap();
            assert!(
                accepted
                    .evaluate(&publication.reveal_stacks(&[signed]).unwrap())
                    .unwrap()
                    .is_none()
            );
        }
        assert!(m.check(NET, &graph(id + 2, &c), c.layout()).is_err());
        assert!(m.check(Some("signet"), &g, c.layout()).is_err());
        for i in 0..3 {
            artifacts[i][0] ^= 1;
            assert!(!verify(&artifacts, &m));
            artifacts[i][0] ^= 1;
        }
        let mut doubled = artifacts.clone();
        doubled[0].copy_within(0..20, 20);
        let mut bad_key = m.clone();
        bad_key.statement.objects[0].hash = *blake3::hash(&doubled[0]).as_bytes();
        bad_key.commitment = M1.commit(&bad_key.statement).unwrap();
        assert!(!verify(&doubled, &bad_key));
        let mut altered = m.clone();
        altered.statement.constants[0][0] ^= 1;
        assert!(M1.verify(&altered).is_err());
        let evaluate = |stacks: &[Vec<Vec<u8>>]| {
            accept(
                NET,
                &g,
                &c,
                &m,
                m.commitment,
                m.statement.reject_hash,
                artifacts.each_ref().map(Cursor::new),
            )
            .unwrap()
            .evaluate(stacks)
        };
        assert_eq!(evaluate(&stacks).unwrap().is_none(), valid);
        stacks[0][1] = vec![8];
        assert!(evaluate(&stacks).is_err());
    }
}

#[test]
#[ignore = "requires a locally generated Narrow v2 tape and several GiB of disk"]
fn real_narrow_roundtrip() {
    let bytes = std::fs::read(std::env::var("STARK_ZTAP").unwrap()).unwrap();
    let c = Circuit::from_local_tape(&bytes).unwrap();
    let g = graph(1, &c);
    let message = c.assignment(&bytes).unwrap();
    eprintln!("Narrow layout {:?}", c.layout());
    let op = Operator::derive(NET, &g, &rand::random()).unwrap();
    let mut files = std::array::from_fn(|_| tempfile::tempfile().unwrap());
    let m = op.setup(NET, &c, files.each_mut()).unwrap();
    let stacks = op.sign_assignment(&m, &message).unwrap();
    let v = accept(NET, &g, &c, &m, m.commitment, m.statement.reject_hash, files).unwrap();
    assert!(v.evaluate(&stacks).unwrap().is_none());
}

#[test]
fn isolated_public_transcript() {
    use std::{
        fs::{self, File},
        process::Command,
    };
    let Ok(role) = std::env::var("STARK_GC_CHILD_ROLE") else {
        let shared = tempfile::tempdir().unwrap();
        for role in ["operator", "challenger"] {
            let result = Command::new(std::env::current_exe().unwrap())
                .current_dir(shared.path())
                .env("STARK_GC_CHILD_ROLE", role)
                .args(["--exact", "stark_gc::tests::isolated_public_transcript", "--nocapture"])
                .status()
                .unwrap();
            assert!(result.success());
        }
        return;
    };
    let c = Circuit::from_local_tape(&sample_tape(&[0; 96], true)).unwrap();
    for (id, valid) in [(1, true), (2, false)] {
        let g = graph(id, &c);
        let names = ["wots", "translation", "gates"].map(|kind| format!("{id}-{kind}"));
        let transcript = format!("{id}-public");
        if role == "operator" {
            let op = Operator::derive(NET, &g, &rand::random()).unwrap();
            let m = op.setup(NET, &c, names.map(|f| File::create(f).unwrap())).unwrap();
            let public = [17; 96];
            let bytes = c.encode(&sample_tape(&public, valid), &public).unwrap();
            let stacks = op.sign_frozen(NET, &m, &public, &bytes).unwrap();
            fs::write(
                transcript,
                bincode::serialize(&(m.commitment, m.statement.reject_hash, m, stacks)).unwrap(),
            )
            .unwrap();
        } else {
            assert_eq!(role, "challenger");
            let (agreed, lock, m, stacks): (Digest, [u8; 20], Manifest, Vec<Vec<Vec<u8>>>) =
                bincode::deserialize(&fs::read(transcript).unwrap()).unwrap();
            let v = accept(NET, &g, &c, &m, agreed, lock, names.map(|f| File::open(f).unwrap()))
                .unwrap();
            assert_eq!(v.evaluate(&stacks).unwrap().is_none(), valid);
        }
    }
}
