def adversary(oracle) -> int:
    # What you captured: the challenge, and the target's first refusal of it.
    rec = oracle.recorded()
    # rec["rand"], rec["autn"]: hex strings.
    # rec["first"]: {"cause": ..., "auts": hex string or None}
    #
    # Send the captured challenge to the phone in the cell (at most 3 times).
    now = oracle.replay()
    # now["cause"]: "synch-failure", "mac-failure" or "auth-failure"
    # now["auts"]: 28 hex digits (Conc(SQN_MS), then MAC-S) or None
    #
    # TODO: return 1 if the phone is the target, else 0. This guesses.
    return 1
