# Claim index

Pinned upstream commit: 0085a1ff885d6a446369cf73a4430f75af22be55

| Claim | Case | Expected | Source |
| --- | --- | --- | --- |
| 13 hash domains | domain-count | 13 | include/xrpl/protocol/HashPrefix.h:51-93 |
| every prefix is 4 bytes | prefix-length | True | include/xrpl/protocol/HashPrefix.h:28-35 |
| transactionID prefix is TXN plus zero | prefix-txn | TXN\x00 | include/xrpl/protocol/HashPrefix.h:51-93 |
| all prefixes unique | prefix-unique | 13 | model |
| same payload differs across domains | domain-separation | False | model |
| one payload gives 13 distinct hashes | all-domains-distinct-hash | 13 | model |
| unknown domain rejected | unknown-domain-rejected | True | model |
| TXN big-endian value | big-endian-value | 0x54584E00 | include/xrpl/protocol/HashPrefix.h:28-35 |
