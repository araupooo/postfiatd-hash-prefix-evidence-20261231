# postfiatd hash-prefix domain separation evidence

Pinned upstream commit: 0085a1ff885d6a446369cf73a4430f75af22be55

harness.py is a stdlib-only synthetic model. It does not execute postfiatd.

## Claims

- Prefix construction: a 3-letter tag plus a zero byte forms a 4-byte big-endian domain prefix (include/xrpl/protocol/HashPrefix.h:28-35, makePrefix). Literal upstream excerpt: `return static_cast<std::uint32_t>(c1) << 24 |` Case prefix-length, expected True; case big-endian-value, expected 0x54584E00 for TXN.
- Domains: transactionID TXN, txNode SND, leafNode MLN, innerNode MIN, ledgerMaster LWR, txSign STX, txMultiSign SMT, validation VAL, proposal PRP, manifest MAN, paymentChannelClaim CLM, credential CRD, batch BCH (include/xrpl/protocol/HashPrefix.h:51-93). Case domain-count, expected 13; case prefix-txn, expected TXN plus zero byte.
- Uniqueness: all 13 prefixes are distinct (model check over the cited table). Case prefix-unique, expected 13.
- Domain separation (model): SHA-512 of prefix plus payload, truncated to 32 bytes; identical payloads differ across domains. Cases domain-separation (expected False for equality), all-domains-distinct-hash (expected 13), unknown-domain-rejected (expected True).

## Scope limits

Model-only claims are labeled model. The truncation model mirrors the cited prefix use; exact upstream hash objects are not executed here.
