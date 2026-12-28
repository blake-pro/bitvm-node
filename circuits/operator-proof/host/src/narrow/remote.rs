//! The post-compression stages on the Operator's GPU server.
//!
//! The server proves the bridge shrink, the binary stage and the four narrow rounds as one job
//! (`/narrow/v1` of `zkm-gpu-server`) and verifies every proof natively before it records the
//! next tape. The job runs for tens of minutes, so it is submitted and polled; its id is the hash
//! of the request, and a retry of the same request finds the job already started.

use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use reqwest::StatusCode;
use reqwest::blocking::{Client, Response};
use serde::Deserialize;
use zkm_binary_stark::config::MachineProof;
use zkm_sdk::poseidon2::{ProofWithPublicValues, ZKMVerifyingKey};

use super::NarrowProof;

const POLL: Duration = Duration::from_secs(5);
/// One request, the tape's download included.
const REQUEST: Duration = Duration::from_secs(900);
/// How long the server may stay unreachable while its job runs.
const UNREACHABLE: Duration = Duration::from_secs(180);
/// The grinds are geometric: twice the expected time is common, six hours is a stuck job.
const DEADLINE: Duration = Duration::from_secs(6 * 3600);
const ZTAP_V2: &[u8] = b"ZTAP\x02\x00\x00\x00";

#[derive(Debug, Deserialize)]
struct Status {
    id: String,
    state: String,
    #[serde(default)]
    steps: Vec<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    proof_bytes: Option<usize>,
    #[serde(default)]
    tape_bytes: Option<usize>,
    #[serde(default)]
    schedules: Vec<String>,
}

/// The server origin of `endpoint`, which may be the Twirp base the SDK client takes.
pub(super) fn origin(endpoint: &str) -> Result<String> {
    let url = reqwest::Url::parse(endpoint)
        .with_context(|| format!("invalid narrow endpoint {endpoint:?}"))?;
    ensure!(
        matches!(url.scheme(), "http" | "https") && url.host_str().is_some(),
        "narrow endpoint {endpoint:?} is not an HTTP URL"
    );
    if !matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")) {
        tracing::warn!(
            "narrow endpoint {endpoint:?} is not loopback: its tape is trusted as local prover output"
        );
    }
    Ok(url.origin().ascii_serialization())
}

/// A failure that another attempt may not meet: the proof builder retries I/O errors in place
/// and gives up on the others.
fn transient(what: String) -> anyhow::Error {
    anyhow::Error::new(std::io::Error::other(what))
}

/// The server is busy with another job (409) or in trouble (5xx): transient. Anything else is
/// its verdict on this request.
fn refused(response: Response) -> anyhow::Error {
    let status = response.status();
    let body: String = response.text().unwrap_or_default().chars().take(400).collect();
    let what = format!("GPU server answered {status}: {body}");
    if status == StatusCode::CONFLICT || status.is_server_error() {
        transient(what)
    } else {
        anyhow::anyhow!(what)
    }
}

fn status_of(response: Response) -> Result<Status> {
    if !response.status().is_success() {
        return Err(refused(response));
    }
    response.json().context("decode the narrow job's status")
}

fn download(http: &Client, url: &str, expected: Option<usize>) -> Result<Vec<u8>> {
    let response = http.get(url).send().with_context(|| format!("GET {url}"))?;
    if !response.status().is_success() {
        return Err(refused(response));
    }
    let bytes = response.bytes().with_context(|| format!("read {url}"))?.to_vec();
    ensure!(expected.is_none_or(|n| n == bytes.len()), "{url}: truncated download");
    Ok(bytes)
}

/// Prove `bundle`'s post-compression stages on the server at `origin` and check the result
/// against `schedules`, the rounds this build pins.
pub(super) fn finish(
    origin: &str,
    bundle: &ProofWithPublicValues,
    vk: &ZKMVerifyingKey,
    schedules: &[String],
) -> Result<NarrowProof> {
    // The caller may sit on an async runtime's thread, where a blocking client cannot run.
    std::thread::scope(|scope| {
        scope
            .spawn(|| run(origin, bundle, vk, schedules))
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

fn run(
    origin: &str,
    bundle: &ProofWithPublicValues,
    vk: &ZKMVerifyingKey,
    schedules: &[String],
) -> Result<NarrowProof> {
    let jobs = format!("{origin}/narrow/v1/jobs");
    let request = bincode::serialize(&(vk, &bundle.public_values, &bundle.proof))?;
    let http = Client::builder().timeout(REQUEST).build()?;
    let started = Instant::now();

    let response = http
        .post(&jobs)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(request)
        .send()
        .with_context(|| format!("POST {jobs}"))?;
    if response.status() == StatusCode::NOT_FOUND {
        bail!("GPU server at {origin} has no narrow-round route; it predates this build");
    }
    let mut status = status_of(response).context("submit the narrow job")?;
    let job = format!("{jobs}/{}", status.id);
    tracing::info!(job = %status.id, "narrow rounds submitted to the GPU server");

    let mut reported = 0;
    let mut unreachable_since = None::<Instant>;
    loop {
        for step in status.steps.iter().skip(reported) {
            tracing::info!(job = %status.id, "{step}");
        }
        reported = reported.max(status.steps.len());
        match status.state.as_str() {
            "done" => break,
            "running" => {}
            "failed" => bail!(
                "narrow job failed on the GPU server: {}",
                status.error.as_deref().unwrap_or("no reason given")
            ),
            other => bail!("unknown narrow job state {other:?}"),
        }
        if started.elapsed() > DEADLINE {
            return Err(transient(format!("narrow job still running after {DEADLINE:?}")));
        }
        std::thread::sleep(POLL);
        match http.get(&job).send() {
            Ok(response) if response.status() == StatusCode::NOT_FOUND => {
                return Err(transient(
                    "GPU server no longer knows the narrow job: it restarted or took another"
                        .to_owned(),
                ));
            }
            Ok(response) => {
                status = status_of(response)?;
                unreachable_since = None;
            }
            Err(error) => {
                let since = *unreachable_since.get_or_insert_with(Instant::now);
                if since.elapsed() > UNREACHABLE {
                    return Err(error).context("GPU server unreachable while the narrow job ran");
                }
                tracing::warn!(job = %status.id, "narrow job status: {error}");
            }
        }
    }

    ensure!(
        status.schedules == schedules,
        "GPU server proved other rounds than this build pins: {:?}",
        status.schedules
    );
    let bytes = download(&http, &format!("{job}/proof"), status.proof_bytes)?;
    let tape = download(&http, &format!("{job}/tape"), status.tape_bytes)?;
    bincode::deserialize::<MachineProof>(&bytes).context("GPU server returned no Narrow proof")?;
    ensure!(tape.starts_with(ZTAP_V2), "GPU server returned no ZTAP v2 tape");
    // The server keeps the tape until it is told to drop it or takes another job.
    if let Err(error) = http.delete(&job).send() {
        tracing::warn!(job = %status.id, "narrow job not released: {error}");
    }
    tracing::info!(
        job = %status.id,
        secs = started.elapsed().as_secs(),
        proof_bytes = bytes.len(),
        tape_bytes = tape.len(),
        "narrow rounds proved on the GPU server"
    );
    Ok(NarrowProof { bytes, tape, public_values: bundle.public_values.to_vec() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_origin_drops_the_twirp_path() {
        assert_eq!(origin("http://127.0.0.1:30100/twirp/").unwrap(), "http://127.0.0.1:30100");
        assert_eq!(origin("http://localhost:3000").unwrap(), "http://localhost:3000");
        assert!(origin("127.0.0.1:3000").is_err());
        assert!(origin("file:///tmp/x").is_err());
    }

    #[test]
    fn only_io_failures_are_retried() {
        let is_io = |error: &anyhow::Error| error.chain().any(|cause| cause.is::<std::io::Error>());
        assert!(is_io(&transient("busy".to_owned())));
        assert!(!is_io(&anyhow::anyhow!("narrow job failed on the GPU server")));
    }

    #[test]
    fn a_status_decodes_with_and_without_its_results() {
        let running: Status =
            serde_json::from_str(r#"{"id":"ab","state":"running","steps":["bridge shrink"]}"#)
                .unwrap();
        assert_eq!((running.state.as_str(), running.steps.len()), ("running", 1));
        assert!(running.proof_bytes.is_none() && running.schedules.is_empty());
        let done: Status = serde_json::from_str(
            r#"{"id":"ab","state":"done","elapsed_secs":1.5,"steps":[],"error":null,
                "proof_bytes":3,"tape_bytes":9,"schedules":["a","b"]}"#,
        )
        .unwrap();
        assert_eq!((done.proof_bytes, done.tape_bytes), (Some(3), Some(9)));
        assert_eq!(done.schedules, ["a", "b"]);
    }

    /// Against a live server, as the proof builder runs: `NARROW_ELF`, a guest without input
    /// built with zkm-zkvm's `imm-wrap-vk`, is proved by the SDK client the environment selects
    /// (`ZKM_PROVER=cuda CUDA_RUN_DOCKER=0 CUDA_ENDPOINT=...`), and its stages after compression
    /// by the server at `ZKM_NARROW_ENDPOINT`.
    #[test]
    #[ignore = "requires a GPU server and a guest ELF"]
    fn a_proof_is_narrowed_on_the_gpu_server() {
        let endpoint = origin(&std::env::var(super::super::ENV_NARROW_ENDPOINT).unwrap()).unwrap();
        let elf = std::fs::read(std::env::var("NARROW_ELF").unwrap()).unwrap();
        let client = std::sync::Arc::new(proof_builder::ProverClient::from_env());
        let (pk, vk) = client.setup(&elf);
        let started = Instant::now();
        let (bundle, cycles, _) =
            proof_builder::prove_timed(&client, &pk, &zkm_sdk::ZKMStdin::new()).unwrap();
        client.verify(&bundle, &vk).unwrap();
        println!("compressed {cycles} cycles in {:.1} s", started.elapsed().as_secs_f64());
        let schedules = super::super::paper_rounds().map(|s| format!("{s:?}"));
        let started = Instant::now();
        let narrow = finish(&endpoint, &bundle, &vk, &schedules).unwrap();
        assert_eq!(narrow.public_values, bundle.public_values.to_vec());
        assert!(narrow.tape.starts_with(ZTAP_V2));
        println!(
            "narrowed in {:.1} s: proof {} bytes, tape {} bytes",
            started.elapsed().as_secs_f64(),
            narrow.bytes.len(),
            narrow.tape.len()
        );
    }
}
