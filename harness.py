import hashlib

PREFIXES = {
    "transactionID": b"TXN\x00",
    "txNode": b"SND\x00",
    "leafNode": b"MLN\x00",
    "innerNode": b"MIN\x00",
    "ledgerMaster": b"LWR\x00",
    "txSign": b"STX\x00",
    "txMultiSign": b"SMT\x00",
    "validation": b"VAL\x00",
    "proposal": b"PRP\x00",
    "manifest": b"MAN\x00",
    "paymentChannelClaim": b"CLM\x00",
    "credential": b"CRD\x00",
    "batch": b"BCH\x00",
}

def domain_hash(name, payload):
    if name not in PREFIXES:
        raise ValueError("unknown domain")
    return hashlib.sha512(PREFIXES[name] + payload).digest()[:32]

def rejected(fn):
    try:
        fn()
        return False
    except ValueError:
        return True

cases = []
def case(cid, desc, got, expected):
    cases.append((cid, desc, got, expected))

case("domain-count", "13 hash domains", len(PREFIXES), 13)
case("prefix-length", "every prefix is 4 bytes", all(len(v) == 4 for v in PREFIXES.values()), True)
case("prefix-unique", "all prefixes unique", len(set(PREFIXES.values())), 13)
case("prefix-txn", "transactionID prefix TXN zero", PREFIXES["transactionID"], b"TXN\x00")
case("prefix-snd", "txNode prefix SND zero", PREFIXES["txNode"], b"SND\x00")
case("prefix-mln", "leafNode prefix MLN zero", PREFIXES["leafNode"], b"MLN\x00")
case("prefix-min", "innerNode prefix MIN zero", PREFIXES["innerNode"], b"MIN\x00")
case("prefix-lwr", "ledgerMaster prefix LWR zero", PREFIXES["ledgerMaster"], b"LWR\x00")
case("prefix-stx", "txSign prefix STX zero", PREFIXES["txSign"], b"STX\x00")
case("prefix-smt", "txMultiSign prefix SMT zero", PREFIXES["txMultiSign"], b"SMT\x00")
case("prefix-val", "validation prefix VAL zero", PREFIXES["validation"], b"VAL\x00")
case("prefix-prp", "proposal prefix PRP zero", PREFIXES["proposal"], b"PRP\x00")
case("prefix-man", "manifest prefix MAN zero", PREFIXES["manifest"], b"MAN\x00")
case("prefix-clm", "paymentChannelClaim prefix CLM zero", PREFIXES["paymentChannelClaim"], b"CLM\x00")
case("prefix-crd", "credential prefix CRD zero", PREFIXES["credential"], b"CRD\x00")
case("prefix-bch", "batch prefix BCH zero", PREFIXES["batch"], b"BCH\x00")
case("prefix-zero-tail", "every prefix ends with zero byte", all(v[3] == 0 for v in PREFIXES.values()), True)
case("hash-length", "domain hash truncated to 32 bytes", len(domain_hash("transactionID", b"x")), 32)
case("domain-separation", "same payload differs across domains", domain_hash("transactionID", b"same") == domain_hash("txSign", b"same"), False)
case("domain-deterministic", "same domain and payload deterministic", domain_hash("validation", b"v") == domain_hash("validation", b"v"), True)
case("payload-sensitivity", "different payload differs in same domain", domain_hash("validation", b"a") == domain_hash("validation", b"b"), False)
case("all-domains-distinct-hash", "one payload gives 13 distinct hashes", len({domain_hash(k, b"p") for k in PREFIXES}), 13)
case("unknown-domain-rejected", "unknown domain rejected", rejected(lambda: domain_hash("nope", b"x")), True)
case("prefix-not-payload", "prefix changes hash vs raw payload", domain_hash("transactionID", b"x") == hashlib.sha512(b"x").digest()[:32], False)
case("empty-payload-ok", "empty payload hashes", len(domain_hash("batch", b"")), 32)
case("big-endian-value", "TXN prefix big-endian value", int.from_bytes(PREFIXES["transactionID"], "big"), 0x54584E00)
case("sign-vs-multisign", "sign and multisign domains differ", domain_hash("txSign", b"m") == domain_hash("txMultiSign", b"m"), False)
case("leaf-vs-inner", "leaf and inner node domains differ", domain_hash("leafNode", b"n") == domain_hash("innerNode", b"n"), False)
case("claim-vs-credential", "claim and credential domains differ", domain_hash("paymentChannelClaim", b"c") == domain_hash("credential", b"c"), False)
case("proposal-vs-validation", "proposal and validation domains differ", domain_hash("proposal", b"p") == domain_hash("validation", b"p"), False)

lines = []
passed = 0
for cid, desc, got, expected in cases:
    ok = got == expected
    passed += 1 if ok else 0
    lines.append(f"case {cid} {'PASS' if ok else 'FAIL'} {desc}")
lines.append(f"cases={len(cases)} passed={passed} failed={len(cases)-passed}")
body = "\n".join(lines) + "\n"
print(body, end="")
print("results_sha256=" + hashlib.sha256(body.encode()).hexdigest())
print("HARNESS OK" if passed == len(cases) else "HARNESS FAIL")
