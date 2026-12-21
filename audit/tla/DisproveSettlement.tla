---- MODULE DisproveSettlement ----
\* The outpoint is authenticated. Only version and sequence type distinguish
\* D spends. A label and a public mismatch can share one non-witness txid.
EXTENDS Naturals
CONSTANTS LagRetries, GiveUpOnMissingWithdraw
ASSUME LagRetries \in Nat \ {0} /\ GiveUpOnMissingWithdraw \in BOOLEAN
QC == "QC"
CIK == "CIK"
Take1 == "Take1"
Take2 == "Take2"
OtherIn == "Other"
Outputs == {"Template","Modified"}
Spend(c,i,o,l) == [conn |-> c, inputs |-> i, outputs |-> o, leaf |-> l]
ValidSpends ==
    {Spend("G",i,o,"NA") : i \in {QC,CIK,OtherIn}, o \in Outputs}
    \cup {Spend("G",i,"Template","NA") : i \in {Take1,Take2}}
    \cup {Spend("D",<<v,"Time",pos>>,o,l) : v \in {2,3}, pos \in {0,1}, o \in Outputs, l \in {"Reject","Mismatch"}}
    \cup {Spend("D",<<2,"Height",pos>>,o,"Timelock") : pos \in {0,1}, o \in Outputs}
Txid(s) == <<s.inputs,s.outputs>>
Det(k,x,t) == [kind |-> k,index |-> x,txid |-> t]
NoDet == Det("None",0,<<OtherIn,"Template">>)
DisproveKinds == {"QuickChallenge","ChallengeIncompleteKickoff","Disprove"}
TrueKind(s) ==
    IF s.conn = "D" THEN IF s.leaf \in {"Reject","Mismatch"} THEN "Disprove" ELSE "NotDisprove"
    ELSE CASE s.inputs = QC -> "QuickChallenge"
           [] s.inputs = CIK -> "ChallengeIncompleteKickoff"
           [] OTHER -> "NotDisprove"
TrueIndex(s) == 0
IsDisprove(s) == TrueKind(s) \in DisproveKinds
Classify(s) ==
    IF s.conn = "D" THEN
        IF s.inputs[1] >= 2 /\ s.inputs[2] = "Time" THEN Det("Disprove",0,Txid(s)) ELSE NoDet
    ELSE CASE s.inputs = QC -> Det("QuickChallenge",0,Txid(s))
           [] s.inputs = CIK -> Det("ChallengeIncompleteKickoff",0,Txid(s))
           [] OTHER -> NoDet

\* What confirmed_connector_spend can get back from the Bitcoin backend.
Backend == {"Ok", "TxMissing", "HashMismatch", "NotSpendingConnector"}
WithdrawStatuses == {"None", "Initialized", "Processing", "Canceled", "Complete", "Disproved"}
Min(a, b) == IF a <= b THEN a ELSE b

VARIABLES
    spend,      \* the transaction that spends the watched connector (fixed)
    confirmed,  \* that spend is confirmed
    connA,      \* Kickoff Connector-A: "Unspent", "Challenge" or "Take1"
    graph,      \* local graph: "Open" while scanning, "Disprove" once detected
    det,        \* the DetectedDisprove handed to the DisproveSent signal
    scanResult, \* outcome of the last scan: "Pending", "None", "Retry", "Disprove"
    relayer,    \* this node is a committee relayer
    withdraw,   \* WithdrawStatus of the graph on Goat
    spv,        \* the GOAT SPV client covers the spend's block
    job,        \* finish_disproved job: "Absent", "Pending", "Done", "Ignored", "GaveUp", "Rejected"
    attempts    \* runs of that job (capped at LagRetries)

vars == <<spend, confirmed, connA, graph, det, scanResult, relayer, withdraw, spv, job, attempts>>

TypeOK ==
    /\ spend \in ValidSpends
    /\ confirmed \in BOOLEAN /\ spv \in BOOLEAN /\ relayer \in BOOLEAN
    /\ connA \in {"Unspent", "Challenge", "Take1"}
    /\ graph \in {"Open", "Disprove"}
    /\ det.kind \in DisproveKinds \cup {"None"}
    /\ scanResult \in {"Pending", "None", "Retry", "Disprove"}
    /\ withdraw \in WithdrawStatuses
    /\ job \in {"Absent", "Pending", "Done", "Ignored", "GaveUp", "Rejected"}
    /\ attempts \in 0..LagRetries

\* Connector-A as Bitcoin allows it next to the spend: Take-1 also spends the
\* guardian connector and Connector-A, so it excludes every disprove. Funding can spend C early.
ConnAFits(s, a) ==
    /\ (s.conn = "G" /\ s.inputs = Take1) => a = "Take1"
    /\ IsDisprove(s) => a # "Take1"


Init ==
    /\ spend \in ValidSpends
    /\ connA \in {a \in {"Unspent", "Challenge", "Take1"} : ConnAFits(spend, a)}
    /\ confirmed = FALSE
    /\ graph = "Open"
    /\ det = NoDet
    /\ scanResult = "Pending"
    /\ relayer \in BOOLEAN
    /\ withdraw \in WithdrawStatuses
    /\ spv = FALSE
    /\ job = "Absent"
    /\ attempts = 0

------------------------------------------------------------------------------
\* Bitcoin and Goat environment.

Confirm == ~confirmed /\ confirmed' = TRUE /\ UNCHANGED <<spend, connA, graph, det, scanResult, relayer, withdraw, spv, job, attempts>>

SpvCatchUp == confirmed /\ ~spv /\ spv' = TRUE /\ UNCHANGED <<spend, confirmed, connA, graph, det, scanResult, relayer, withdraw, job, attempts>>

\* A malicious operator may or may not call initWithdraw at any time.
OperatorInitWithdraw ==
    /\ withdraw = "None" /\ withdraw' = "Initialized"
    /\ UNCHANGED <<spend, confirmed, connA, graph, det, scanResult, relayer, spv, job, attempts>>

\* Another relayer's finishWithdrawDisproved lands first.
OtherRelayerSettles ==
    /\ confirmed /\ spv /\ IsDisprove(spend) /\ withdraw # "Disproved"
    /\ withdraw' = "Disproved"
    /\ UNCHANGED <<spend, confirmed, connA, graph, det, scanResult, relayer, spv, job, attempts>>

------------------------------------------------------------------------------
\* Graph scan (scan_graph_chain_state) for this graph's connector.

Scan(b) ==
    /\ graph = "Open"
    /\ UNCHANGED <<spend, confirmed, connA, relayer, withdraw, spv, attempts>>
    /\ IF ~confirmed THEN
           /\ scanResult' = "Pending" /\ UNCHANGED <<graph, det, job>>
       ELSE IF b # "Ok" THEN
           /\ scanResult' = "Retry" /\ UNCHANGED <<graph, det, job>>
       ELSE LET r == Classify(spend) IN
           IF r.kind = "None" THEN
               /\ scanResult' = "None" /\ UNCHANGED <<graph, det, job>>
           ELSE
               /\ scanResult' = "Disprove" /\ graph' = "Disprove" /\ det' = r
               \* DisproveSent is routed to JOB_FINISH_DISPROVED for relayers only.
               /\ job' = IF relayer THEN "Pending" ELSE "Absent"

------------------------------------------------------------------------------
\* finish_disproved. rpcOk = FALSE: a Goat or Bitcoin RPC failed (transient).

SettlementAccepted ==
    det.kind = TrueKind(spend) /\ det.index = TrueIndex(spend) /\ det.txid = Txid(spend)

JobRun(rpcOk) ==
    /\ job = "Pending"
    /\ attempts' = Min(attempts + 1, LagRetries)
    /\ UNCHANGED <<spend, confirmed, connA, graph, det, scanResult, relayer, spv>>
    /\ IF ~rpcOk THEN UNCHANGED <<withdraw, job>>
       ELSE IF ~relayer THEN job' = "Ignored" /\ UNCHANGED withdraw
       ELSE IF withdraw = "Disproved" THEN job' = "Ignored" /\ UNCHANGED withdraw
       ELSE IF GiveUpOnMissingWithdraw /\ withdraw = "None" THEN
           \* withdraw_missing: wait, then give up for good.
           /\ job' = IF attempts < LagRetries THEN "Pending" ELSE "GaveUp"
           /\ UNCHANGED withdraw
       ELSE IF connA = "Take1" THEN job' = "Ignored" /\ UNCHANGED withdraw
       \* btc.get_tx(challenge_finish_txid): only the txid that is on chain.
       ELSE IF ~(confirmed /\ det.txid = Txid(spend)) THEN UNCHANGED <<withdraw, job>>
       ELSE IF ~spv THEN UNCHANGED <<withdraw, job>>
       ELSE IF SettlementAccepted THEN withdraw' = "Disproved" /\ job' = "Done"
       ELSE job' = "Rejected" /\ UNCHANGED withdraw

Next ==
    \/ Confirm \/ SpvCatchUp \/ OperatorInitWithdraw \/ OtherRelayerSettles
    \/ \E b \in Backend : Scan(b)
    \/ \E ok \in BOOLEAN : JobRun(ok)

\* Fairness: the spend confirms, SPV catches up, and the backend and Goat
\* RPC answer correctly infinitely often. Nothing forces the operator to
\* call initWithdraw or another relayer to act.
Fairness ==
    /\ WF_vars(Confirm) /\ WF_vars(SpvCatchUp)
    /\ WF_vars(Scan("Ok")) /\ WF_vars(JobRun(TRUE))

Spec == Init /\ [][Next]_vars /\ Fairness

------------------------------------------------------------------------------
\* Part 1 properties.

\* A graph only becomes Disprove from a confirmed spend that really is a
\* disprove, with its kind and actual on-chain txid.
DisproveMatchesActualSpend ==
    graph = "Disprove" =>
        /\ confirmed
        /\ IsDisprove(spend)
        /\ det.kind = TrueKind(spend)
        /\ det.index = TrueIndex(spend)
        /\ det.txid = Txid(spend)

\* Takes and arbitrary operator spends never make a disprove.
NonDisproveSpendsKeepGraphOpen == ~IsDisprove(spend) => graph = "Open"

\* An unconfirmed spend or a backend error is retried, never terminal.
RetryIsNotTerminal == scanResult \in {"Pending", "Retry"} => graph = "Open"

\* Reward, change and anchor outputs do not change the classification:
\* the spend classifies like every valid spend that differs only in outputs.
OutputsDoNotChangeClassification ==
    \A t \in ValidSpends :
        (t.conn = spend.conn /\ t.inputs = spend.inputs)
            => /\ Classify(t).kind = Classify(spend).kind
               /\ Classify(t).index = Classify(spend).index

\* Every confirmed disprove is eventually recognised.
DisproveEventuallyDetected == IsDisprove(spend) => <>(graph = "Disprove")

------------------------------------------------------------------------------
\* Part 2 properties.

\* Our finishWithdrawDisproved is only sent by a relayer, after a disprove
\* was detected, not over a Take-1, for the confirmed actual txid once SPV
\* covers it, and never when Goat already shows Disproved.
SubmitGuarded ==
    [][(job' = "Done" /\ job # "Done") =>
        /\ relayer /\ graph = "Disprove" /\ connA # "Take1"
        /\ confirmed /\ det.txid = Txid(spend) /\ spv
        /\ withdraw # "Disproved"]_vars

\* Disproved is final on Goat.
DisprovedIsAbsorbing == [][withdraw = "Disproved" => withdraw' = "Disproved"]_withdraw

\* WithdrawStatus None is never given up on.
NoneNeverGivenUp == job # "GaveUp"

\* H7: an operator whose Kickoff is disproved on Bitcoin without any
\* initWithdraw is slashed on Goat, given a relayer, proof availability and
\* fair scheduling.
RogueKickoffSlashed ==
    (relayer /\ IsDisprove(spend) /\ withdraw = "None") => <>(withdraw = "Disproved")

\* The same for every starting WithdrawStatus.
DisproveEventuallySettled ==
    (relayer /\ IsDisprove(spend)) => <>(withdraw = "Disproved")

====
