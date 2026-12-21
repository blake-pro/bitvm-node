---- MODULE BridgeSafety ----
(* WCI is block zero. Complete may follow after F matures. One honest
   challenger can post a reject label without waiting for CommitPubin.
   Publication checks the join. DisputeDecision covers public mismatches. *)
EXTENDS Integers, ShippedTimelockValues

VARIABLES net, h, proofValid, watchtower, ack, branchAt,
          e, f, d, completeAt
vars == <<net, h, proofValid, watchtower, ack, branchAt,
          e, f, d, completeAt>>

Max(a, b) == IF a >= b THEN a ELSE b
(* Complete heights that dominate the rest. The defences run relative to    *)
(* the Complete, and Take-2 needs both max(completeAt + D, F) and an open F:   *)
(*  - 0: the Complete with WCI, as before;                                  *)
(*  - F - D: the latest Complete whose Take-2 still waits for F, which gives *)
(*    the defences the least time of any Complete up to F - D;               *)
(*  - F: Connector-F has matured, so Take-2 waits only for D. Every Complete *)
(*    in F - D..F has the same D window; this one leaves the most WCI-     *)
(*    rooted spends of F to the operator's choice.                         *)
CompleteHeights == {0, Max(0, ConnectorF[net] - ConnectorD[net]), ConnectorF[net]}
Horizon == ConnectorF[net] + ConnectorD[net]
             + 2 * ActionWindow[net] + 3

Init ==
    /\ net \in Networks
    /\ h = 1
    /\ proofValid \in BOOLEAN
    /\ watchtower = "open" /\ ack = "open" /\ branchAt = 0
    /\ e = "open" /\ f = "open" /\ d = "open"
    /\ completeAt \in CompleteHeights

TypeOk ==
    /\ net \in Networks /\ h \in 1..Horizon /\ proofValid \in BOOLEAN
    /\ watchtower \in {"open", "challenged", "timeout"}
    /\ ack \in {"open", "acked", "timeout", "nacked"}
    /\ e \in {"open", "committed", "timeout"}
    /\ f \in {"open", "timeout", "nacked", "take2"}
    /\ d \in {"open", "disproved", "take2"}
    /\ branchAt \in 0..h /\ completeAt \in CompleteHeights

(* Source: graph_scan.rs watchtower_flow, Commit-Timeout signal at :697.  *)
(* T6 alone gates it; unresolved watchtower branches do not.              *)
CommitTimeoutEnabled ==
    /\ e = "open" /\ f = "open" /\ h >= OperatorCommit[net] + 1
(* Source: graph_scan.rs watchtower_flow, NackReady at :648-659.           *)
NackEnabled ==
    /\ watchtower = "challenged" /\ h > branchAt
    /\ ack = "open" /\ f = "open" /\ h >= OperatorAck[net] + 1
DisproveEnabled == ~proofValid /\ d = "open" /\ h > completeAt

(* Action: the operator publishes an ACK, even without a WT challenge.    *)
(* Source: goat transactions/watchtower_challenge.rs operator_challenge_ack. *)
PublishAck ==
    /\ ack = "open" /\ ack' = "acked" /\ branchAt' = h
    /\ UNCHANGED <<net, h, proofValid, watchtower, e, f, d, completeAt>>

(* Action: an optional watchtower challenge confirms. No honest WT is    *)
(* assumed: one honest verifier must still protect against invalid proof. *)
PublishWatchtowerChallenge ==
    /\ watchtower = "open" /\ watchtower' = "challenged" /\ branchAt' = h
    /\ UNCHANGED <<net, h, proofValid, ack, e, f, d, completeAt>>

(* Action: the operator may spend the WT timeout, but may withhold it.     *)
(* Source: goat WatchtowerChallengeTimeoutTransaction, WCI-rooted CSV.    *)
WatchtowerTimeout ==
    /\ watchtower = "open" /\ ack = "open" /\ h >= WatchtowerChallenge[net]
    /\ watchtower' = "timeout" /\ ack' = "timeout" /\ branchAt' = h
    /\ UNCHANGED <<net, h, proofValid, e, f, d, completeAt>>

(* Action: the operator publishes its WOTS pubin evidence. The E leaf     *)
(* does not require watchtower resolution, unlike the honest node's job. *)
PublishPubin ==
    /\ e = "open" /\ e' = "committed"
    /\ UNCHANGED <<net, h, proofValid, watchtower, ack, branchAt, f, d, completeAt>>

(* Actions: honest verifier defences, confirmed at h.                     *)
CommitTimeout ==
    /\ CommitTimeoutEnabled
    /\ e' = "timeout" /\ f' = "timeout"
    /\ UNCHANGED <<net, h, proofValid, watchtower, ack, branchAt, d, completeAt>>
Nack ==
    /\ NackEnabled /\ ack' = "nacked" /\ f' = "nacked"
    /\ UNCHANGED <<net, h, proofValid, watchtower, branchAt, e, d, completeAt>>

Disprove ==
    /\ DisproveEnabled /\ d' = "disproved"
    /\ UNCHANGED <<net, h, proofValid, watchtower, ack, branchAt, e, f, completeAt>>

(* Action: Take-2 spends D and F at their actual CSV maturity.             *)
(* Source: goat transactions/take2.rs, ConnectorD and ConnectorF inputs.  *)
Take2 ==
    /\ d = "open" /\ f = "open"
    /\ h >= completeAt + ConnectorD[net] /\ h >= ConnectorF[net]
    /\ d' = "take2" /\ f' = "take2"
    /\ UNCHANGED <<net, h, proofValid, watchtower, ack, branchAt, e, completeAt>>

(* Do not let time starve an enabled honest defence beyond its budget.    *)
Tick ==
    /\ h < Horizon
    /\ ~(CommitTimeoutEnabled /\ h >= OperatorCommit[net] + 1 + ActionWindow[net])
    /\ ~(NackEnabled /\ h >= Max(OperatorAck[net] + 1, branchAt + 1) + ActionWindow[net])
    /\ ~(DisproveEnabled /\ h >= completeAt + DisproveWindow[net])
    /\ h' = h + 1
    /\ UNCHANGED <<net, proofValid, watchtower, ack, branchAt, e, f, d, completeAt>>

(* Once D or F is spent, Take-2 can no longer happen and D never reopens,  *)
(* so no later step can violate a requirement; the model stops there.     *)
Next == /\ d = "open" /\ f = "open"
        /\ \/ PublishAck \/ PublishWatchtowerChallenge \/ WatchtowerTimeout \/ PublishPubin
           \/ CommitTimeout \/ Nack \/ Disprove \/ Take2 \/ Tick
Spec == Init /\ [][Next]_vars

(* Protocol requirements, not expected failures or recorded attack traces. *)
NoInvalidProofTake2 == d = "take2" => proofValid
Take2HasCommittedPubin == d = "take2" => e = "committed"
====
