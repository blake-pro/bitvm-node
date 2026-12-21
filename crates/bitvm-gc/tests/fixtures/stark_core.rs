//! Isolated strict-relay node for the opt-in Phase 3 test.
use bitcoin::{Address, Amount, OutPoint, Transaction, consensus::encode::serialize_hex};
use serde_json::Value;
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

pub struct Core {
    bin: PathBuf,
    data: tempfile::TempDir,
    port: u16,
    node: Option<std::process::Child>,
}

impl Core {
    pub fn start() -> Self {
        let bin = PathBuf::from(
            std::env::var_os("BITCOIN_BIN")
                .expect("set BITCOIN_BIN to Bitcoin Core 31 bin directory"),
        );
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut core = Self { bin, data: tempfile::tempdir().unwrap(), port, node: None };
        core.node = Some(
            core.cmd("bitcoind")
                .args([
                    "-listen=0",
                    "-networkactive=0",
                    "-printtoconsole=0",
                    "-acceptnonstdtxn=0",
                    "-fallbackfee=0.00002",
                    "-minrelaytxfee=0.00001",
                ])
                .spawn()
                .unwrap(),
        );
        assert!(
            core.cmd("bitcoin-cli")
                .args(["-rpcwait", "-rpcwaittimeout=30", "getblockcount"])
                .output()
                .unwrap()
                .status
                .success()
        );
        let network: Value = serde_json::from_str(&core.call("getnetworkinfo", &[])).unwrap();
        assert_eq!(network["version"], 310000, "strict fixture requires Bitcoin Core 31.0");
        core.call("createwallet", &["test"]);
        core.mine(101);
        core.check_standard_policy();
        core
    }

    fn check_standard_policy(&self) {
        // A signed spend to bare OP_TRUE is consensus-valid but nonstandard.
        let coins: Value = serde_json::from_str(&self.call("listunspent", &[])).unwrap();
        let c = &coins[0];
        let mut tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: OutPoint::new(
                    c["txid"].as_str().unwrap().parse().unwrap(),
                    c["vout"].as_u64().unwrap() as u32,
                ),
                ..Default::default()
            }],
            output: vec![bitcoin::TxOut {
                value: Amount::from_sat(4_999_999_000),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        for standard in [true, false] {
            if standard {
                let address: Address<_> = self
                    .call("getnewaddress", &[])
                    .parse::<Address<bitcoin::address::NetworkUnchecked>>()
                    .unwrap()
                    .require_network(bitcoin::Network::Regtest)
                    .unwrap();
                tx.output[0].script_pubkey = address.script_pubkey();
            } else {
                tx.output[0].script_pubkey = bitcoin::ScriptBuf::from_bytes(vec![0x51]);
            }
            let signed: Value = serde_json::from_str(
                &self.call("signrawtransactionwithwallet", &[&serialize_hex(&tx)]),
            )
            .unwrap();
            assert_eq!(signed["complete"], true);
            let r: Value = serde_json::from_str(
                &self.call("testmempoolaccept", &[&format!("[{}]", signed["hex"])]),
            )
            .unwrap();
            assert_eq!(r[0]["allowed"], standard, "{r}");
            if !standard {
                assert_eq!(r[0]["reject-reason"], "scriptpubkey", "{r}");
            }
        }
    }

    fn cmd(&self, bin: &str) -> Command {
        let mut c = Command::new(self.bin.join(bin));
        c.arg("-regtest")
            .arg(format!("-datadir={}", self.data.path().display()))
            .arg(format!("-rpcport={}", self.port));
        c
    }

    fn call(&self, method: &str, args: &[&str]) -> String {
        let mut c = self
            .cmd("bitcoin-cli")
            .args(["-stdin", method])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if !args.is_empty() {
            writeln!(c.stdin.take().unwrap(), "{}", args.join("\n")).unwrap();
        }
        let r = c.wait_with_output().unwrap();
        assert!(r.status.success(), "{method}: {}", String::from_utf8_lossy(&r.stderr));
        String::from_utf8(r.stdout).unwrap().trim().to_owned()
    }

    pub fn tip(&self) -> String {
        self.call("getbestblockhash", &[])
    }

    pub fn disconnect(&self, block: &str) {
        self.call("invalidateblock", &[block]);
    }

    pub fn mine(&self, n: u32) {
        self.call("generatetoaddress", &[&n.to_string(), &self.call("getnewaddress", &[])]);
    }

    pub fn coin(&self, address: &Address, amount: Amount) -> OutPoint {
        let txid =
            self.call("sendtoaddress", &[&address.to_string(), &format!("{:.8}", amount.to_btc())]);
        let tx: Value =
            serde_json::from_str(&self.call("getrawtransaction", &[&txid, "1"])).unwrap();
        let i = tx["vout"]
            .as_array()
            .unwrap()
            .iter()
            .position(|o| o["scriptPubKey"]["address"] == address.to_string())
            .unwrap();
        self.mine(1);
        OutPoint::new(txid.parse().unwrap(), i as u32)
    }

    pub fn submit(&self, tx: &Transaction) {
        assert_eq!(
            self.call("sendrawtransaction", &[&serialize_hex(tx)]),
            tx.compute_txid().to_string()
        );
    }

    pub fn check(&self, tx: &Transaction, allowed: bool) {
        let r: Value = serde_json::from_str(
            &self.call("testmempoolaccept", &[&format!("[\"{}\"]", serialize_hex(tx))]),
        )
        .unwrap();
        assert_eq!(r[0]["allowed"], allowed, "{r}");
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        if let Some(mut node) = self.node.take() {
            if !self.cmd("bitcoin-cli").arg("stop").output().is_ok_and(|r| r.status.success()) {
                let _ = node.kill();
            }
            let _ = node.wait();
        }
    }
}
