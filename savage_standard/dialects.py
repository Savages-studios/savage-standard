"""Per-dialect verification adapters.

Each adapter re-implements its dialect's own verification from the
producing source code (clean-room) and returns a Leg list. A leg is one
independently recomputed check. Overall dialect result:

- "pass"  — every checkable leg passed, none unverifiable;
- "structural" — every checkable leg passed, but at least one leg is
  unverifiable in principle from the artifact (e.g. a signature scheme
  with no stdlib verifier, or a MAC the producer never persisted);
- "fail"  — at least one recomputed check failed (tamper evidence);
- "unverifiable" — nothing could be recomputed at all.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field

from . import canonical, mldsa


@dataclass
class Leg:
    name: str
    status: str  # "pass" | "fail" | "unverifiable"
    detail: str = ""


@dataclass
class DialectResult:
    dialect: str
    legs: list = field(default_factory=list)
    claim: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)

    @property
    def result(self) -> str:
        if any(l.status == "fail" for l in self.legs):
            return "fail"
        if self.legs and all(l.status == "pass" for l in self.legs):
            return "pass"
        if any(l.status == "pass" for l in self.legs):
            return "structural"
        return "unverifiable"


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _read_bytes(path) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def _read_sha(path) -> str:
    return _sha(_read_bytes(path))


def _hex64(s) -> bool:
    return (isinstance(s, str) and len(s) == 64
            and all(c in "0123456789abcdef" for c in s))


# ── Marketplace delivery-ledger ─────────────────────────────────────────────

_ENTRY_BODY_KEYS = ("schema", "seq", "kind", "orderId", "recordedAt",
                    "payload", "prevHash")

#: Schema of the pair object: the two receipts of one order, as returned
#: by the ledger's ``receiptsFor()`` / ``orderStatus()``, plus this
#: marker. The pair — not either receipt alone — is the marketplace's
#: unit of proof: the delivery receipt binds the payment receipt by
#: entry hash and by receipt digest, and neither binding is checkable
#: from one side alone.
PAIR_SCHEMA = "savage/delivery-receipt-pair/1"
_RECEIPT_SCHEMA = "savage/delivery-receipt/1"


def marketplace_pair_native(payment: dict, delivery: dict) -> dict:
    """Form the pair native payload for an SRE-1 envelope from the two
    receipts of one fulfilled order (the dicts the ledger's
    ``receiptsFor()`` returns). The receipts travel verbatim; this adds
    only the pair schema marker so the envelope's native is
    self-describing. An unmarked ``{"payment": …, "delivery": …}``
    object in exactly the ``receiptsFor()`` shape is also detected as
    this dialect (see ``verify.detect``)."""
    return {"schema": PAIR_SCHEMA, "payment": payment, "delivery": delivery}


def verify_marketplace(receipt: dict, pair: dict | None = None,
                       artifact_dir: str | None = None) -> DialectResult:
    r = DialectResult(dialect="marketplace-delivery")
    entry = receipt.get("entry") or {}
    body = {k: entry.get(k) for k in _ENTRY_BODY_KEYS}
    r.claim = {"kind": receipt.get("kind"), "orderId": receipt.get("orderId"),
               "sku": (entry.get("payload") or {}).get("sku")}
    try:
        recomputed = _sha(canonical.jcs(body).encode("utf-8"))
        r.legs.append(Leg("entry-hash", "pass" if recomputed == entry.get("entryHash")
                          else "fail", "entryHash recomputed over JCS body"))
    except canonical.CanonicalError as e:
        r.legs.append(Leg("entry-hash", "fail", f"uncanonicalizable: {e}"))
    core = {k: v for k, v in receipt.items() if k != "receiptDigest"}
    try:
        recomputed = _sha(canonical.jcs(core).encode("utf-8"))
        r.legs.append(Leg("receipt-digest", "pass" if recomputed == receipt.get("receiptDigest")
                          else "fail", "receiptDigest recomputed over receipt core"))
    except canonical.CanonicalError as e:
        r.legs.append(Leg("receipt-digest", "fail", f"uncanonicalizable: {e}"))
    if pair is not None:
        pay, dlv = (receipt, pair) if receipt.get("kind") == "payment" else (pair, receipt)
        checks = [
            ("pair-order", pay.get("orderId") == dlv.get("orderId")),
            ("pair-binding", (dlv.get("entry", {}).get("payload") or {}).get("paymentEntryHash")
             == pay.get("entry", {}).get("entryHash")),
            ("pair-receipt-binding", dlv.get("paymentReceiptDigest") == pay.get("receiptDigest")),
            ("pair-sku", (pay.get("entry", {}).get("payload") or {}).get("sku")
             == (dlv.get("entry", {}).get("payload") or {}).get("sku")),
        ]
        for name, ok in checks:
            r.legs.append(Leg(name, "pass" if ok else "fail", "payment/delivery pair binding"))
        for a in (dlv.get("entry", {}).get("payload") or {}).get("artifacts", []):
            path = os.path.join(artifact_dir, a["name"]) if artifact_dir else None
            if path and os.path.exists(path):
                data = _read_bytes(path)
                ok = _sha(data) == a["sha256"] and len(data) == a["bytes"]
                r.legs.append(Leg(f"artifact:{a['name']}", "pass" if ok else "fail",
                                  "delivered artifact bytes re-hashed"))
            else:
                r.legs.append(Leg(f"artifact:{a['name']}", "unverifiable",
                                  "artifact bytes not supplied; digest attests bytes at recording time only"))
    r.notes.append("Hash-bound, not signed (the dialect's own boundary). recordedAt is producer-reported.")
    return r


def verify_marketplace_pair(payment, delivery,
                            artifact_dir: str | None = None) -> DialectResult:
    """Verify a delivery-ledger receipt PAIR as one native object.

    The pair is the dialect's unit of proof (the producer's own
    ``verifyReceiptPair`` takes both receipts, never one). Before this
    adapter, the universal verifier understood only a single receipt:
    a pair presented whole matched no dialect (UNVERIFIABLE), and the
    one signed route carried the delivery receipt inside the envelope
    while the payment receipt rode outside it as an unsigned
    verifier-side input (``--pair``), so no signature bound it and no
    pair leg ran unless the caller supplied it. As a pair native, both
    receipts sit inside the envelope, under its digest and signature.

    Legs mirror the producer's receipts-alone checks, recomputed
    independently: each receipt's entry hash and receipt digest, the
    slot/shape coherence of both members, the four pair bindings
    (order, entry-hash binding, receipt-digest binding, SKU), and the
    delivered-artifact legs. Malformed members fail the pair-shape leg
    and stop there — a claimed pair that is not a pair is REJECTED,
    never passed and never crashed on.
    """
    r = DialectResult(dialect="marketplace-delivery-pair")
    problems = []
    for slot, rec, want in (("payment", payment, "payment"),
                            ("delivery", delivery, "delivery")):
        if not isinstance(rec, dict):
            problems.append(f"{slot} member is not an object")
            continue
        if rec.get("schema") != _RECEIPT_SCHEMA:
            problems.append(f"{slot} member schema is not {_RECEIPT_SCHEMA}")
        if rec.get("kind") != want:
            problems.append(f"{slot} member kind is {rec.get('kind')!r}, not {want!r}")
        entry = rec.get("entry")
        if not isinstance(entry, dict):
            problems.append(f"{slot} member carries no ledger entry")
            continue
        if entry.get("kind") != want:
            problems.append(f"{slot} entry kind is {entry.get('kind')!r}, not {want!r}")
        if entry.get("orderId") != rec.get("orderId"):
            problems.append(f"{slot} entry belongs to a different order than its receipt")
    r.legs.append(Leg("pair-shape", "fail" if problems else "pass",
                      "; ".join(problems) if problems else
                      "both members are delivery receipts in their named slots, "
                      "each entry agreeing with its receipt"))
    if problems:
        r.notes.append("Pair members are malformed; the pair's own binding "
                       "checks cannot run and are not claimed.")
        return r

    def prefixed(result, prefix):
        return [Leg(f"{prefix}{leg.name}", leg.status, leg.detail)
                for leg in result.legs]

    r.legs += prefixed(verify_marketplace(payment), "payment-")
    r.legs += prefixed(verify_marketplace(delivery), "delivery-")
    paired = verify_marketplace(delivery, pair=payment,
                                artifact_dir=artifact_dir)
    r.legs += [leg for leg in paired.legs
               if leg.name.startswith(("pair-", "artifact:"))]
    pay_payload = (payment.get("entry") or {}).get("payload") or {}
    r.claim = {"kind": "pair", "orderId": payment.get("orderId"),
               "sku": pay_payload.get("sku"),
               "paymentEntryHash": (payment.get("entry") or {}).get("entryHash"),
               "deliveryEntryHash": (delivery.get("entry") or {}).get("entryHash")}
    r.notes.append("Hash-bound, not signed (the dialect's own boundary). "
                   "recordedAt is producer-reported. A signature, when the "
                   "pair travels in an SRE-1 envelope, is the envelope's "
                   "signature leg — the receipts themselves carry none.")
    return r


# ── Atlas call receipts (savage-api-atlas, fix #82) ─────────────────────────
#
# The producer is savage-api-atlas's call.py; its envelope dialect is
# "atlas-call" over native schema "savage/atlas-call/1". The envelope
# layer itself is the SHARED SRE-1 implementation (vendored into the
# Atlas from this package — see vendor/atlas_call_v1.py for the
# pre-convergence producer, whose receipts this adapter still judges);
# this adapter owns only the dialect legs the envelope layer cannot
# recompute: the producer's own native-consistency rules, lifted
# leg-for-leg from call.py's verify_envelope (gate agreement, the
# response-body digest pointer, body content, result consistency).
#
# Adaptation rule (same as the pair side-channel fix in #81): the
# verdict semantics must not depend on which side of the envelope the
# checker sits. The dialect legs below recompute the producer's own
# native-consistency rules from the receipt itself. Note on chain
# handling: the envelope layer already binds chain.prev_digest into
# the recomputed envelope digest, so a rewritten predecessor pointer
# fails envelope-digest under BOTH verifiers; the producer's separate
# chain-link leg additionally compares the pointer against a sequence
# the verifier is shown (verify_call_log / benchmark chains), which a
# single-envelope verifier has no input for — the standard therefore
# runs no chain-link leg here, and the producer keeps that check in
# its own sequence-aware paths (see the fix-#82 convergence record in
# GROUND_TRUTH).

ATLAS_DIALECT = "atlas-call"
ATLAS_NATIVE_SCHEMA = "savage/atlas-call/1"

#: SHA-256 of the pre-convergence call.py (savage-api-atlas main
#: d9c24a21) against which this adapter's leg semantics were derived.
#: The byte-exact source travels with this package at
#: vendor/atlas_call_v1.py; tests pin the two together.
ATLAS_CALL_SOURCE_SHA256 = (
    "85bf414fe1485ffdac345388fae3fbaf8182c9b3e0c6988ea9803d65451fa38e")


def is_atlas_call_envelope(env) -> bool:
    """True when an SRE-1 envelope carries an Atlas call receipt: the
    issuer names the atlas-call dialect AND the subject names the
    atlas-call native schema. Both must agree — a mismatched envelope
    falls back to generic native handling (which finds no dialect and
    says so), never to a half-applied adapter."""
    if not isinstance(env, dict):
        return False
    issuer = env.get("issuer") or {}
    subject = env.get("subject") or {}
    return (issuer.get("dialect") == ATLAS_DIALECT
            and subject.get("native_schema") == ATLAS_NATIVE_SCHEMA)


def verify_atlas_call(native, envelope=None) -> DialectResult:
    """The atlas-call dialect legs, recomputed from the native receipt
    (and, for the gate/pointer legs, the wrapping envelope — the same
    inputs the producer's own verify_envelope uses).

    Legs mirror call.py exactly:
    - gate-verdict-vs-native: the envelope's gate.verdict equals the
      native receipt's status (an envelope WITHOUT a gate member
      cannot satisfy this — the producer fails it the same way);
    - body-digest-pointer: when the native records a response-body
      digest, subject.artifact_hashes must carry that exact digest as
      a response-body entry;
    - body-content: response bytes are never embedded, so content is
      unverifiable in principle — the leg that caps every body-carrying
      Atlas receipt at VERIFIED-STRUCTURAL, by the producer's design;
    - result-consistency: a success status without an HTTP status is a
      contradiction and fails.
    """
    r = DialectResult(dialect="atlas-call")
    if not isinstance(native, dict):
        r.legs.append(Leg("native-shape", "fail",
                          "native receipt is not an object"))
        return r
    env = envelope if isinstance(envelope, dict) else {}
    r.claim = {"need": native.get("need"), "status": native.get("status"),
               "route": ((native.get("route_chosen") or {}).get("name"))}
    verdict = (env.get("gate") or {}).get("verdict")
    r.legs.append(Leg("gate-verdict-vs-native",
                      "pass" if verdict == native.get("status") else "fail",
                      "gate.verdict equals the native receipt's status"))
    result = native.get("result") or {}
    body_sha = result.get("body_sha256")
    if body_sha:
        recorded = None
        for h in (env.get("subject") or {}).get("artifact_hashes", []):
            if isinstance(h, dict) and h.get("kind") == "response-body":
                recorded = h.get("sha256")
        r.legs.append(Leg("body-digest-pointer",
                          "pass" if recorded == body_sha else "fail",
                          "subject.artifact_hashes carries the response body digest"))
        r.legs.append(Leg("body-content", "unverifiable",
                          "response bytes are not embedded; body content itself "
                          "cannot be recomputed from the receipt alone"))
    else:
        r.legs.append(Leg("body-digest-pointer", "unverifiable",
                          "no response body digest recorded (no body was captured)"))
    if result.get("http_status") is None and native.get("status") == "success":
        r.legs.append(Leg("result-consistency", "fail",
                          "status success without an HTTP status"))
    else:
        r.legs.append(Leg("result-consistency", "pass",
                          "status and HTTP status are consistent"))
    r.notes.append("Atlas call receipt: proves the stored URL answered at "
                   "call time with the recorded status and body digest — "
                   "not that the body was the data the need wanted "
                   "(relevance is the producer's benchmark claim, audited "
                   "separately). recorded_at is producer-reported.")
    return r


# ── sia-v6-core benchmark receipts ──────────────────────────────────────────

def verify_siacore(records: list) -> DialectResult:
    r = DialectResult(dialect="siav6core-benchmark")
    prev = None
    ok_chain, ok_hash, ok_seq, ok_schema = True, True, True, True
    for i, rec in enumerate(records):
        if rec.get("schema") != "sia.benchmark-receipt.v1":
            ok_schema = False
        if rec.get("seq") != i:
            ok_seq = False
        if rec.get("prev_hash") != prev:
            ok_chain = False
        body = {k: v for k, v in rec.items() if k != "receipt_hash"}
        try:
            if _sha(canonical.sorted_compact(body).encode("utf-8")) != rec.get("receipt_hash"):
                ok_hash = False
        except Exception:
            ok_hash = False
        prev = rec.get("receipt_hash")
    for name, ok in (("schema", ok_schema), ("sequence", ok_seq),
                     ("chain-linkage", ok_chain), ("receipt-hashes", ok_hash)):
        r.legs.append(Leg(name, "pass" if ok else "fail", f"{len(records)} record(s)"))
    if records:
        r.claim = {"acceptance": records[-1].get("acceptance"),
                   "records": len(records),
                   "recorded_at_utc": records[-1].get("recorded_at_utc")}
    r.notes.append("A receipt proves a run happened with these outputs; it does not make a failing gate pass.")
    return r


# ── Relay event log ─────────────────────────────────────────────────────────

def verify_relay(records: list) -> DialectResult:
    r = DialectResult(dialect="relay-event-log")
    prev = "0" * 64
    ok = True
    for i, rec in enumerate(records):
        body = {k: rec.get(k) for k in ("seq", "ts", "kind", "data", "prev")}
        if rec.get("prev") != prev:
            ok = False
            break
        if _sha(canonical.sorted_compact(body).encode("utf-8")) != rec.get("hash"):
            ok = False
            break
        if rec.get("seq") != i + 1:
            ok = False
            break
        prev = rec["hash"]
    r.legs.append(Leg("hash-chain", "pass" if ok else "fail",
                      f"{len(records)} event(s), genesis prev = 0*64"))
    if records:
        r.claim = {"events": len(records), "tip": prev,
                   "first_kind": records[0].get("kind"), "last_kind": records[-1].get("kind")}
    return r


# ── Breakthrough evidence ───────────────────────────────────────────────────

_EVIDENCE_FIELDS = ("candidateId", "lawId", "outcome", "source", "method",
                    "observedAt", "payload")
_SELF_SOURCES = {"self", "candidate", "asserted", "assertion"}
_PROMO_PREFIXES = ("promotion:", "gold:", "receipt:", "cycle:")
FLOOR = 0.85


def _record_problem(rec, candidate_id):
    if not isinstance(rec, dict):
        return "malformed"
    if (not isinstance(rec.get("candidateId"), str)
            or not isinstance(rec.get("lawId"), str)
            or rec.get("outcome") not in ("pass", "fail")
            or not isinstance(rec.get("source"), str) or not rec.get("source")
            or not isinstance(rec.get("method"), str) or not rec.get("method")
            or not isinstance(rec.get("observedAt"), str)
            or not isinstance(rec.get("payload"), str)
            or not isinstance(rec.get("digest"), str)):
        return "malformed"
    if rec["candidateId"] != candidate_id:
        return "candidate-mismatch"
    text = canonical.js_stringify_ordered([(k, rec[k]) for k in _EVIDENCE_FIELDS])
    if _sha(text.encode("utf-8")) != rec["digest"]:
        return "digest-mismatch"
    if rec["source"] == candidate_id or rec["source"] in _SELF_SOURCES:
        return "self-asserted"
    if any(rec["source"].startswith(p) for p in _PROMO_PREFIXES):
        return "promotion-derived"
    return None


def verify_breakthrough(book: dict, bound_laws: dict | None = None,
                        score_claim: dict | None = None,
                        artifact_dir: str | None = None) -> DialectResult:
    r = DialectResult(dialect="breakthrough-evidence")
    all_digests_ok = True
    total_rejected = 0
    summaries = {}
    for cid, records in book.items():
        valid_pass, valid_fail, rejected = set(), set(), []
        seen_digests = set()
        for rec in records:
            problem = _record_problem(rec, cid)
            if problem is None and rec.get("digest") in seen_digests:
                problem = "digest-mismatch"
            if problem:
                if problem == "digest-mismatch":
                    all_digests_ok = False
                rejected.append({"lawId": rec.get("lawId") if isinstance(rec, dict) else None,
                                 "reason": problem})
                continue
            seen_digests.add(rec["digest"])
            (valid_pass if rec["outcome"] == "pass" else valid_fail).add(rec["lawId"])
        total_rejected += len(rejected)
        laws = (bound_laws or {}).get(cid)
        if laws:
            bound = len(laws)
            passed = len([l for l in laws if l in valid_pass and l not in valid_fail])
            score = passed / bound if bound else 0.0
            eligible = bound > 0 and score >= FLOOR and not valid_fail
            unmeasured = [l for l in laws if l not in valid_pass and l not in valid_fail]
            summaries[cid] = {"score": score, "eligible": eligible,
                              "unmeasured": unmeasured, "rejected": rejected}
        else:
            summaries[cid] = {"score": None, "eligible": None,
                              "note": "bound-law set not supplied; score not derivable",
                              "rejected": rejected}
    r.legs.append(Leg("evidence-digests", "pass" if all_digests_ok else "fail",
                      "every record digest recomputed over the fixed-order canonical form"))
    # RT-SS-2 (2026-12-09): this leg previously reported "pass"
    # unconditionally, even when its own detail counted refused
    # records. A firewall that refused records has done its job *and*
    # the book is tainted: the leg fails, so the refusal can never be
    # mistaken for a clean pass.
    r.legs.append(Leg("provenance-firewall",
                      "fail" if total_rejected else "pass",
                      f"{total_rejected} record(s) refused by the dialect's own provenance rules"))
    for cid, s in summaries.items():
        if s["score"] is None:
            r.legs.append(Leg(f"score:{cid}", "unverifiable", s["note"]))
        else:
            r.legs.append(Leg(f"score:{cid}", "pass",
                              f"re-derived score {s['score']:.4f}, eligible={s['eligible']}, unmeasured={len(s['unmeasured'])}"))
    if score_claim:
        for cid, claimed in score_claim.items():
            derived = summaries.get(cid, {})
            match = (derived.get("score") == claimed.get("score")
                     and derived.get("eligible") == claimed.get("promotionEligible"))
            r.legs.append(Leg(f"checker-consistency:{cid}", "pass" if match else "fail",
                              "claimed PrimitiveScoreResult vs independent re-derivation"))
    if artifact_dir:
        seen_paths = set()
        for records in book.values():
            for rec in records:
                try:
                    payload = json.loads(rec.get("payload") or "")
                except Exception:
                    continue
                path = payload.get("path")
                if not path or path in seen_paths:
                    continue
                seen_paths.add(path)
                full = os.path.join(artifact_dir, path)
                if os.path.exists(full):
                    measured = _read_sha(full)
                    ok = measured == payload.get("measuredSha256") and bool(payload.get("digestMatch"))
                    r.legs.append(Leg(f"measured-artifact:{path}", "pass" if ok else "fail",
                                      "artifact bytes re-hashed against the measurer's sealed payload"))
                else:
                    r.legs.append(Leg(f"measured-artifact:{path}", "unverifiable",
                                      "measured artifact not supplied"))
    r.claim = {"candidates": summaries}
    return r


# ── SIA-v6 benchmark manifest ───────────────────────────────────────────────

# Reporter thresholds (benchmark/reporter.py), recomputed, not trusted.
_CERT_TIERS = ((0.95, 90.0, "CERTIFIED"), (0.85, 80.0, "CERTIFIED WITH DEGRADATION"),
               (0.70, 0.0, "RESEARCH-ONLY"))


def verify_siav6_manifest(manifest: dict, artifact_dir: str | None = None,
                          suite_summary_csv: str | None = None) -> DialectResult:
    r = DialectResult(dialect="siav6-benchmark-manifest")
    r.claim = {"run_id": manifest.get("run_id"), "engine": manifest.get("engine"),
               "certification_status": manifest.get("certification_status")}
    for name, art in (manifest.get("artifacts") or {}).items():
        path = os.path.join(artifact_dir, os.path.basename(art["path"])) if artifact_dir else None
        if path and os.path.exists(path):
            ok = _read_sha(path) == art["sha256"]
            r.legs.append(Leg(f"artifact:{name}", "pass" if ok else "fail",
                              "manifest-listed artifact bytes re-hashed"))
        else:
            r.legs.append(Leg(f"artifact:{name}", "unverifiable",
                              "artifact bytes not supplied"))
    if suite_summary_csv:
        import csv, io
        rows = list(csv.DictReader(io.StringIO(suite_summary_csv)))
        try:
            total = sum(float(row["total_points"]) for row in rows)
            pct = (sum(float(row["certified_pct"]) * float(row["total_points"])
                       for row in rows) / total if total else 0.0)
            mean = (sum(float(row["mean_score"]) * float(row["total_points"])
                        for row in rows) / total if total else 0.0)
            status = "FAILED CERTIFICATION"
            for pmin, mmin, label in _CERT_TIERS:
                if pct / 100.0 >= pmin and mean >= mmin:
                    status = label
                    break
            ok = status == manifest.get("certification_status")
            r.legs.append(Leg("certification-arithmetic", "pass" if ok else "fail",
                              f"recomputed {status} (certified {pct:.2f}%, weighted mean {mean:.2f}) from suite summary"))
        except Exception as e:
            r.legs.append(Leg("certification-arithmetic", "unverifiable", f"suite summary unparsable: {e}"))
    else:
        r.legs.append(Leg("certification-arithmetic", "unverifiable",
                          "suite_summary.csv not supplied"))
    r.legs.append(Leg("record-macs", "unverifiable",
                      "per-record HMACs are verified in-process by the producer and never persisted; "
                      "only the hmac_valid boolean is stored, so record MACs cannot be recomputed from artifacts"))
    return r


# ── CEROS PromotionEngine ───────────────────────────────────────────────────

_DIMENSIONS = ("identity", "build", "theatre", "triad", "newTests", "metrics")


def verify_ceros(receipt: dict) -> DialectResult:
    r = DialectResult(dialect="ceros-promotion")
    r.claim = {"candidateId": receipt.get("candidateId"), "verdict": receipt.get("verdict"),
               "total": receipt.get("total")}
    dims = receipt.get("dimensions") or {}
    shape_ok = (isinstance(receipt.get("candidateId"), str)
                and receipt.get("verdict") in ("PROMOTE", "HOLD", "REJECT", "ESCALATE")
                and isinstance(receipt.get("total"), (int, float))
                and all(isinstance(dims.get(d), (int, float)) for d in _DIMENSIONS)
                and isinstance(receipt.get("evaluatedAt"), str))
    total_ok = shape_ok and abs(sum(dims[d] for d in _DIMENSIONS) - receipt["total"]) < 1e-9
    r.legs.append(Leg("receipt-shape", "pass" if shape_ok else "fail",
                      "PromotionVerdictReceipt fields per src/triadic/PromotionEngine.ts"))
    r.legs.append(Leg("dimension-total", "pass" if total_ok else "fail",
                      "total recomputed as the sum of the six dimensions"))
    core = canonical.js_stringify_ordered([
        ("candidateId", receipt.get("candidateId")),
        ("verdict", receipt.get("verdict")),
        ("total", receipt.get("total")),
        ("dimensions", {d: dims.get(d) for d in _DIMENSIONS}),
        ("evaluatedAt", receipt.get("evaluatedAt")),
    ])
    # RT-SS-1 (2026-12-09): reconstruction is not a check — there is
    # nothing in the receipt to compare the reconstructed core against
    # except the signature itself. This leg therefore never prints
    # "pass": it reports the byte form as unverifiable on its own, and
    # the binding is proven (or not) by the mldsa87-signature leg
    # below, which recomputes over exactly these bytes.
    r.legs.append(Leg("signed-core-form", "unverifiable" if shape_ok else "fail",
                      f"signed core reconstructed byte-exactly ({len(core)} chars) in the "
                      "producer's fixed field order; reconstruction alone proves nothing — "
                      "authenticity is decided by the mldsa87-signature leg over these bytes"))
    falcon = receipt.get("falconSignature") or {}
    sig_hex = falcon.get("signatureHex")
    sig_shape = (isinstance(falcon.get("scheme"), str) and bool(falcon.get("scheme"))
                 and isinstance(sig_hex, str) and len(sig_hex) > 64
                 and all(c in "0123456789abcdefABCDEF" for c in sig_hex)
                 and isinstance(falcon.get("publicKeyHex"), str) and bool(falcon.get("publicKeyHex"))
                 and receipt.get("signature") == sig_hex)
    r.legs.append(Leg("signature-shape", "pass" if sig_shape else "fail",
                      "falconSignature present; receipt.signature mirrors signatureHex"))
    # RT-SS-1: the cryptographic leg is now really checked, by the
    # package's own FIPS 204 ML-DSA-87 verifier (savage_standard.mldsa,
    # stdlib-only). Any edit to verdict, dimensions, total,
    # candidateId or evaluatedAt after signing fails this leg, so a
    # forged receipt no longer verifies like the genuine one. The
    # public key is the one the receipt itself carries (as in the
    # producer's verifyReceipt); issuer trust — whether that key
    # belongs to a trusted issuer — remains the operator's registry
    # question, exactly as it is for the producer.
    if falcon.get("scheme") != "ML-DSA-87":
        r.legs.append(Leg("mldsa87-signature", "unverifiable",
                          f"signature scheme {falcon.get('scheme')!r} is not ML-DSA-87; "
                          "no verifier for it ships in this package"))
    else:
        try:
            sig_bytes = bytes.fromhex(sig_hex or "")
            pk_bytes = bytes.fromhex(falcon.get("publicKeyHex") or "")
        except (ValueError, TypeError):
            sig_bytes = pk_bytes = b""
        if len(sig_bytes) != mldsa.SIG_BYTES or len(pk_bytes) != mldsa.PK_BYTES:
            r.legs.append(Leg("mldsa87-signature", "fail",
                              "signature/public-key bytes are not ML-DSA-87 sized "
                              f"(sig {len(sig_bytes)} B, pk {len(pk_bytes)} B)"))
        else:
            ok = mldsa.verify(pk_bytes, core.encode("utf-8"), sig_bytes)
            r.legs.append(Leg("mldsa87-signature", "pass" if ok else "fail",
                              "ML-DSA-87 (FIPS 204) signature recomputed over the signed core "
                              "by savage_standard.mldsa: " + ("valid" if ok else
                              "INVALID — the signed fields do not match this signature "
                              "(tampered after signing, or signed by another key)")))
    return r


# ── Starr bounce receipt ────────────────────────────────────────────────────

def verify_starr(receipt: dict, artifact_path: str | None = None) -> DialectResult:
    r = DialectResult(dialect="starr-bounce")
    r.claim = {"bounceId": receipt.get("bounceId"),
               "fileName": (receipt.get("artifact") or {}).get("fileName")}
    body = {k: v for k, v in receipt.items() if k != "receiptHash"}
    try:
        recomputed = _sha(canonical.starr(body).encode("utf-8"))
        r.legs.append(Leg("receipt-hash", "pass" if recomputed == receipt.get("receiptHash")
                          else "fail", "receiptHash recomputed over Starr canonicalJson body"))
    except canonical.CanonicalError as e:
        r.legs.append(Leg("receipt-hash", "fail", f"uncanonicalizable: {e}"))
    art = receipt.get("artifact") or {}
    if artifact_path and os.path.exists(artifact_path):
        data = _read_bytes(artifact_path)
        ok = _sha(data) == art.get("sha256") and len(data) == art.get("sizeInBytes")
        r.legs.append(Leg("artifact-bytes", "pass" if ok else "fail",
                          "bounced file bytes re-hashed against the receipt"))
    else:
        r.legs.append(Leg("artifact-bytes", "unverifiable",
                          "bounced file not supplied; measurement values are producer-reported"))
    return r


# ── HELM external benchmark recompute (SIA-E1) ──────────────────────────────

def verify_helm(receipt: dict, artifact_path: str | None = None,
                artifact_dir: str | None = None) -> DialectResult:
    from . import helm as helm_mod
    r = DialectResult(dialect="helm-benchmark")
    claim = receipt.get("claim") or {}
    pub = receipt.get("published") or {}
    inp = receipt.get("inputs") or {}
    rec = receipt.get("recomputation") or {}
    r.claim = {"benchmark": claim.get("benchmark"), "release": claim.get("release"),
               "scenario": claim.get("scenario"), "model": claim.get("model"),
               "metric": claim.get("metric"), "split": claim.get("split"),
               "published": pub.get("value"), "recomputed": rec.get("value"),
               "comparison": rec.get("comparison")}
    shape_ok = (
        receipt.get("schema") == helm_mod.SCHEMA
        and all(isinstance(claim.get(k), str) and claim.get(k)
                for k in ("benchmark", "release", "scenario", "run", "model", "metric", "split"))
        and isinstance(pub.get("value"), (int, float))
        and isinstance(pub.get("sources"), list) and len(pub.get("sources") or []) > 0
        and _hex64(inp.get("sha256"))
        and isinstance(inp.get("bytes"), int)
        and isinstance(inp.get("entries"), int)
        and isinstance(rec.get("value"), (int, float))
        and isinstance(rec.get("instances_with_metric"), int)
        and isinstance(rec.get("sum"), (int, float))
        and isinstance(rec.get("count"), (int, float))
        and isinstance(rec.get("tolerance"), (int, float))
        and rec.get("comparison") in ("match", "delta"))
    r.legs.append(Leg("receipt-shape", "pass" if shape_ok else "fail",
                      "external-benchmark-recompute fields per savage_standard/helm.py"))
    # The comparison statement must be arithmetically consistent with the
    # receipt's own numbers — checkable without the artifact.
    if shape_ok:
        delta = float(rec["value"]) - float(pub["value"])
        consistent = (abs(delta - float(rec.get("delta_vs_published") or 0.0)) <= 1e-12
                      and rec["comparison"] == ("match" if abs(delta) <= float(rec["tolerance"]) else "delta"))
        r.legs.append(Leg("published-comparison", "pass" if consistent else "fail",
                          f"recomputed {rec['value']} vs published {pub['value']}: "
                          f"delta {delta:+.6g}, stated {rec['comparison']}"))
    else:
        r.legs.append(Leg("published-comparison", "unverifiable",
                          "receipt shape failed; comparison cannot be assessed"))
    path = artifact_path
    if path is None and artifact_dir and inp.get("file"):
        cand = os.path.join(artifact_dir, os.path.basename(inp["file"]))
        path = cand if os.path.exists(cand) else None
    if not path or not os.path.exists(path):
        r.legs.append(Leg("input-hash", "unverifiable",
                          "public per-instance artifact not supplied; the receipt pins it by URL + sha256"))
        r.legs.append(Leg("recomputation", "unverifiable",
                          "no artifact bytes to recompute from"))
        r.notes.append("Supply the public per_instance_stats.json (URL in the receipt) "
                       "via --file/--artifacts to recompute the claim itself.")
        return r
    data = _read_bytes(path)
    ok = _sha(data) == inp.get("sha256") and len(data) == inp.get("bytes")
    r.legs.append(Leg("input-hash", "pass" if ok else "fail",
                      "supplied artifact bytes re-hashed against the receipt's pinned input"))
    try:
        entries = helm_mod.parse_per_instance_stats(data)
        merged = helm_mod.merge_metric(entries, str(claim.get("metric")), str(claim.get("split")))
        ok = (merged["entries_in_file"] == inp.get("entries")
              and merged["instances_with_metric"] == rec.get("instances_with_metric")
              and abs(merged["sum"] - float(rec["sum"])) <= 1e-9
              and abs(merged["count"] - float(rec["count"])) <= 1e-9
              and merged["value"] is not None
              and abs(merged["value"] - float(rec["value"])) <= 1e-12)
        detail = (f"merged {merged['instances_with_metric']} instance(s): "
                  f"sum {merged['sum']} / count {merged['count']} = {merged['value']}")
        r.legs.append(Leg("recomputation", "pass" if ok else "fail", detail))
    except Exception as e:
        r.legs.append(Leg("recomputation", "fail", f"artifact does not recompute: {e}"))
    r.notes.append("External claim: the publisher is HELM/CRFM, not Savage. "
                   "A VERIFIED verdict means the published value reproduces from "
                   "HELM's own public per-instance data under HELM's own merge rule.")
    return r
