def adversary(oracle) -> int:
    rec = oracle.recorded()
    now = oracle.replay()
    # A visible cause gives the phone away.
    if now["cause"] == "synch-failure":
        return 1
    if now["cause"] == "mac-failure":
        return 0
    # One message for every failure: compare the concealed SQNs.
    # Same phone, same RAND: Conc XOR Conc = SQN_MS XOR SQN_MS, a small number.
    a = int(rec["first"]["auts"][:12], 16)
    b = int(now["auts"][:12], 16)
    return 1 if (a ^ b) < 2 ** 24 else 0
