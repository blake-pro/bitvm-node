//! Challengers join on the finalized definition without setup state.
use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn independent_challengers_can_challenge_and_disprove_the_same_graph() {
    let instance = Uuid::new_v4();
    let graph = Uuid::new_v4();
    let first = start(Actor::Challenger, false).await;
    let second = start(Actor::Challenger, false).await;
    for node in [&first, &second] {
        assert!(node.session(graph).await.is_none());
        let finalized =
            node.submit(node.message("GraphFinalize", "peer-op", instance, graph, Some(0))).await;
        node.wait_inbox(&finalized, EngineInboxState::Applied).await;
        node.wait_job(graph, JOB_INGEST_FINALIZED, EngineJobState::Done).await;
        // The harness scripts the jobs, so supply the row normally stored by ingest_finalized.
        node.insert_graph_with_id(instance, graph).await;
        node.set_status(instance, graph, GraphStatus::CommitteePresigned).await;
        node.set_status(instance, graph, GraphStatus::OperatorDataPushed).await;
        for (height, from, to, signal, job) in [
            (
                100,
                GraphStatus::OperatorDataPushed,
                GraphStatus::OperatorKickOff,
                PegoutSignal::KickoffSent,
                JOB_CHALLENGE_KICKOFF,
            ),
            (
                101,
                GraphStatus::OperatorKickOff,
                GraphStatus::Challenge,
                PegoutSignal::AssertSent { assert_txid: txid(9) },
                JOB_DISPROVE,
            ),
        ] {
            let event = scan(height, from, to, vec![signal], None).event(graph).unwrap();
            let id = node.submit(event).await;
            node.wait_inbox(&id, EngineInboxState::Applied).await;
            node.wait_job(graph, job, EngineJobState::Done).await;
        }
    }
    first.stop().await;
    second.stop().await;
}
