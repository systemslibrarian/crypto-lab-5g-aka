def adversary(oracle) -> int:
    # Control: read the failure cause and nothing else.
    now = oracle.replay()
    return 1 if now["cause"] == "synch-failure" else 0
