--------------------------- MODULE Finalize ---------------------------
EXTENDS Naturals, Sequences, TLC
VARIABLES phase, loss, polls, reject, writes, trace
Init == /\ phase = "Finalize" /\ loss \in {"Request","Reply","None"}
        /\ polls \in 0..2 /\ reject \in BOOLEAN /\ writes = 0
        /\ trace = <<loss, polls, reject>>
Submit ==
    /\ phase = "Finalize"
    /\ writes' = IF loss = "Request" THEN writes ELSE writes + 1
    /\ phase' = IF loss = "None" THEN "ReadOrder" ELSE "GetNonce"
    /\ loss' = "None"
    /\ UNCHANGED <<polls, reject>>
Recover ==
    /\ phase = "GetNonce" /\ phase' = "ReadOrder"
    /\ UNCHANGED <<loss, polls, reject, writes>>
Read ==
    /\ phase = "ReadOrder"
    /\ phase' = IF writes = 0 THEN "Finalize" ELSE IF polls > 0 THEN "ReadOrder"
                ELSE IF reject THEN "Dead" ELSE "Download"
    /\ polls' = IF writes = 1 /\ polls > 0 THEN polls - 1 ELSE polls
    /\ UNCHANGED <<loss, reject, writes>>
Download ==
    /\ phase = "Download" /\ phase' = "Issued"
    /\ UNCHANGED <<loss, polls, reject, writes>>
Next == /\ (Submit \/ Recover \/ Read \/ Download)
        /\ trace' = Append(trace, phase)
Safe == /\ writes <= 1
        /\ (phase \in {"Issued","Dead"} =>
             (writes = 1 /\ (reject <=> phase = "Dead") /\ PrintT(Append(trace,phase))))
=======================================================================
