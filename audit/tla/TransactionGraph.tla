---- MODULE TransactionGraph ----
EXTENDS Integers, ShippedTimelockValues
\* Complete is block zero. WCI may be earlier or in the same block.
VARIABLES net, wciHeight
vars == <<net,wciHeight>>
Init == net \in Networks /\ wciHeight \in (-ConnectorF[net])..0
Next == FALSE
Spec == Init /\ [][Next]_vars
TypeOk == net \in Networks /\ wciHeight <= 0
Max(a,b) == IF a >= b THEN a ELSE b
Take2Height == Max(ConnectorD[net], wciHeight + ConnectorF[net])
Take1MeetsConfiguredBudget == ConnectorA[net] >= ActionWindow[net]
AckMeetsConfiguredBudget == OperatorAck[net] - WatchtowerChallenge[net] >= ActionWindow[net]
DisproveMeetsConfiguredBudget == ConnectorD[net] > DisproveWindow[net]
LateCommitMeetsConfiguredBudget ==
    Max(0,wciHeight + OperatorCommit[net]) + DisproveWindow[net] < Take2Height
LateAckMeetsConfiguredBudget ==
    Max(0,wciHeight + OperatorAck[net]) + DisproveWindow[net] < Take2Height
TimeoutsMatureBeforeTake2ViaF ==
    /\ OperatorAck[net] + ActionWindow[net] < ConnectorF[net]
    /\ OperatorCommit[net] + ActionWindow[net] < ConnectorF[net]
Take2RequiresBothTimelocks ==
    /\ Take2Height >= ConnectorD[net]
    /\ Take2Height >= wciHeight + ConnectorF[net]
====
