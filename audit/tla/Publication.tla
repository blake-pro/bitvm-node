---- MODULE Publication ----
\* Two groups represent any missing subset. Heights are relative to Kickoff.
EXTENDS Integers, FiniteSets
CONSTANTS Groups, Timeout, Last
VARIABLES h, a, funded, wci, done, complete, expired, d, issued
vars == <<h,a,funded,wci,done,complete,expired,d,issued>>
Init == /\ h = 0 /\ a = "Open" /\ funded = -1 /\ wci = -1
        /\ done = {} /\ complete = -1 /\ expired = FALSE /\ d = "Absent" /\ issued = FALSE
Open == funded >= 0 /\ complete = -1 /\ ~expired
Ready == Open /\ h >= funded + Timeout
Expire == /\ Ready /\ expired' = TRUE
          /\ UNCHANGED <<h,a,funded,wci,done,complete,d,issued>>
Join == /\ Open /\ wci >= 0 /\ done = Groups
        /\ complete' = h /\ d' = "Open"
        /\ UNCHANGED <<h,a,funded,wci,done,expired,issued>>
Issue == /\ a = "Challenge" /\ funded = -1 /\ ~issued /\ issued' = TRUE
         /\ UNCHANGED <<h,a,funded,wci,done,complete,expired,d>>
\* Script also allows early operator funding without honest issuance.
Fund == /\ a # "Take1" /\ funded = -1 /\ funded' = h
        /\ UNCHANGED <<h,a,wci,done,complete,expired,d,issued>>
Next ==
    \/ /\ h < Last /\ h' = h+1 /\ UNCHANGED <<a,funded,wci,done,complete,expired,d,issued>>
    \/ /\ a = "Open" /\ a' = "Challenge" /\ UNCHANGED <<h,funded,wci,done,complete,expired,d,issued>>
    \/ /\ a = "Challenge" /\ a' = "Open" /\ issued' = FALSE
       /\ UNCHANGED <<h,funded,wci,done,complete,expired,d>>
    \/ /\ a = "Open" /\ h >= 2 /\ funded = -1 /\ wci = -1 /\ a' = "Take1"
       /\ UNCHANGED <<h,funded,wci,done,complete,expired,d,issued>>
    \/ Issue \/ Fund
    \/ /\ a # "Take1" /\ wci = -1 /\ wci' = h
       /\ UNCHANGED <<h,a,funded,done,complete,expired,d,issued>>
    \/ /\ Open /\ \E g \in Groups \ done : done' = done \cup {g}
       /\ UNCHANGED <<h,a,funded,wci,complete,expired,d,issued>>
    \/ Join \/ Expire
    \/ /\ d = "Open" /\ d' \in {"Reject","Mismatch"}
       /\ UNCHANGED <<h,a,funded,wci,done,complete,expired,issued>>
    \/ /\ d = "Open" /\ h >= complete+2 /\ h >= wci+3 /\ d' = "Take2"
       /\ UNCHANGED <<h,a,funded,wci,done,complete,expired,issued>>
    \* Disconnect Funding and descendants. Reconfirmation starts a new timer.
    \/ /\ funded >= 0 /\ funded' = -1 /\ done' = {} /\ complete' = -1
       /\ expired' = FALSE /\ d' = "Absent" /\ UNCHANGED <<h,a,wci,issued>>
    \/ /\ wci >= 0 /\ wci' = -1 /\ complete' = -1 /\ d' = "Absent"
       /\ UNCHANGED <<h,a,funded,done,expired,issued>>
Spec == Init /\ [][Next]_vars
JoinRequiresAll == complete >= 0 => done = Groups /\ funded >= 0 /\ wci >= 0 /\ wci <= complete
DualLock == d = "Take2" => complete >= 0 /\ h >= complete+2 /\ h >= wci+3
Exclusive == expired => complete = -1 /\ d = "Absent" /\ funded >= 0 /\ h >= funded+Timeout
NoLateJoin == expired => ~ENABLED Join
Isolated == (a = "Take1" => funded = -1 /\ wci = -1) /\ (issued => a = "Challenge")
TimeoutReachable == (ENABLED Expire) <=> (funded >= 0 /\ ~expired /\ complete = -1 /\ h-funded >= Timeout)
Retention == funded = -1 => ~expired /\ done = {}
Race == (Ready /\ wci >= 0 /\ done = Groups) => ENABLED Join /\ ENABLED Expire
====
