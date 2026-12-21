---- MODULE DisputeDecision ----
\* Independent witnesses. An unavailable GC result cannot suppress public evidence.
EXTENDS Naturals
VARIABLES spent, proof, commit, pubin, acksSettled
vars == <<spent,proof,commit,pubin,acksSettled>>
Init ==
    /\ spent \in BOOLEAN
    /\ proof \in {"Valid","RejectLabel","Unreadable"}
    /\ commit \in {"None","PubinMempool","PubinConfirmed","TimeoutMempool","TimeoutConfirmed"}
    /\ pubin \in {"Consistent","Inconsistent","CheckError"}
    /\ acksSettled \in BOOLEAN
Next == FALSE
Spec == Init /\ [][Next]_vars
Seen == commit \in {"PubinMempool","PubinConfirmed"}
Mismatch == Seen /\ pubin = "Inconsistent"
Decision ==
    IF spent THEN "Done"
    ELSE IF proof = "RejectLabel" \/ Mismatch THEN "Disprove"
    ELSE IF commit = "TimeoutConfirmed" THEN "Done"
    ELSE IF Seen /\ pubin = "Consistent" /\ proof = "Valid" /\ acksSettled THEN "Done"
    ELSE "Retry"
InvalidProofChallengedWithoutCommit == ~spent /\ proof = "RejectLabel" => Decision = "Disprove"
MempoolCommitSuffices == ~spent /\ Mismatch => Decision = "Disprove"
CheckFailureIsNotAVerdict ==
    (~spent /\ commit # "TimeoutConfirmed" /\ ~Mismatch /\ proof # "RejectLabel"
      /\ (proof = "Unreadable" \/ pubin = "CheckError")) => Decision = "Retry"
AcceptOnlyWhenEverythingChecked ==
    (~spent /\ Decision = "Done") =>
        commit = "TimeoutConfirmed" \/ (proof = "Valid" /\ Seen /\ pubin = "Consistent" /\ acksSettled)
ChallengesAreJustified == Decision = "Disprove" => ~spent /\ (proof = "RejectLabel" \/ Mismatch)
====
