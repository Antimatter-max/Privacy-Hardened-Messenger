# Phase 1 report — corrections for Phase 2 (week 1)

Source: `Cryptography-Project-Lit-Review (2).docx`. Apply these in Word, then do one
full read-aloud pass: many sentences were split by stray full stops (e.g. "…metadata. Who is
talking to whom … Is often more sensitive"), and only the ones found so far are listed.

Items marked **[verify]** are facts to check against a primary source before submitting.

---

## 1. Formatting errors the reviewer named

| Where | Now | Fix |
|---|---|---|
| Sec. 2.5 heading | "Threat. Metadata" | "2.5 Threat Model and Metadata" |
| Sec. 3.6 (second one) | "3.6 Synthesis" | Renumber to **3.7 Synthesis**; gaps become **3.8** |
| Sec. 3.7 | "3.7 Gaps identified…" | **3.8 Gaps identified in the literature** (update cross-refs, e.g. "Sec. 3.7" → "Sec. 3.8") |
| Table 1 header | "Study (" | "Study" |
| Ref [19] | "W. Diffie and M. Hellman " directions in cryptography "" | "W. Diffie and M. Hellman, "New directions in cryptography," *IEEE Trans. Inf. Theory*, vol. 22, no. 6, pp. 644–654, 1976." |

## 2. Other broken words / references found

| Where | Now | Fix |
|---|---|---|
| Ref [13] | "On -compromise security" | "On post-compromise security" |
| Ref [3] | "…issues in WhatsApp's mechanism" | "…issues in WhatsApp's handshake mechanism" **[verify title]** |
| Ref [20] | "(PKC) 2006. 207–228." | "in *Public Key Cryptography – PKC 2006*, LNCS 3958, pp. 207–228." |
| Refs (all) | inconsistent commas/quotes ("…forensics " Forensic…) | Use one IEEE style throughout; closing quote after comma: "Title," *Venue* |
| Abstract ¶1 | "messages of than two billion users" | "messages of more than two billion users" |
| Abstract ¶3 | "has security and privacy than what WhatsApp offers" | "has stronger security and privacy than WhatsApp" (and see §3 — also compare with Signal) |
| Sec. 1 ¶1 | "Over the ten years" | "Over the past ten years" |
| Sec. 1 ¶2 | "This way of keeping messages private is good for people. Can be a problem for others." | "…is good for users but creates problems for others." |
| Sec. 1 ¶3 | "real systemsre usually" | "real systems are usually" |
| Sec. 1 ¶3 | "like in a situation" | "such as a seized or lab device" |
| Sec. 2.1 | "Just keeping the message is not enough." | "Keeping the message secret is not enough." |
| Sec. 2.2 | "an one and a private one" | "a public key and a private key" |
| Sec. 2.2 | "because it uses keys and is cheaper" | "because it uses short (32-byte) keys and is fast" |
| Sec. 2.2 | "modern messaging.." | "modern messaging." |
| Sec. 2.4 | "Perfect secrecy (PFS)" | "Perfect forward secrecy (PFS)" |
| Sec. 2.4 | "rely on lived keys" | "rely on short-lived keys" |
| Sec. 2.4 | "Post-compromise security (PCS) is the idea" | "Post-compromise security (PCS) is the complementary idea" |
| Sec. 3.3 | "These are the common in the broader literature" | "These are the most common…" |
| Sec. 3.3 | "a -peer-reviewed overview" | "a non-peer-reviewed overview" |
| Sec. 3.3 | "an complete protocol" | "a complete protocol" |
| Sec. 3.3 | "each offer at one of the three" | "each offer at most one of the three" |
| Sec. 3.4 | "the -quantum future" | "the post-quantum future" |
| Sec. 3.4 | "…FIPS 203 standard than this paper" | "…FIPS 203 standard rather than this paper" |
| Sec. 3.5 | "Sesame for -device operation" | "Sesame for multi-device operation" |
| Sec. 4.4 | "add a -quantum method" | "add a post-quantum key encapsulation (ML-KEM-768)" |
| Sec. 4.4 | "Group messages will use a method than shared keys" | Delete — groups are now out of scope (see §4) |

## 3. Baseline claims to correct (reviewer point 3)

**Sec. 2.1 — replace the last sentence with:**
> A common mistake in the implementation literature [4] is to use raw AES-CBC with no MAC, which
> gives confidentiality but no integrity. This is *not* true of the Signal protocol: Signal and
> WhatsApp encrypt messages with AES-256-CBC followed by HMAC-SHA256 (encrypt-then-MAC), which is
> already authenticated encryption. Our design uses AES-256-GCM for simplicity and speed, not
> because it is stronger.

**Sec. 2.3 — add after the PQXDH sentence:**
> Signal has also deployed sealed sender (2018), which hides the sender's identity from the
> server for most messages, and in 2025 added a post-quantum ratchet (SPQR, the "Triple Ratchet")
> so that ongoing sessions, not only the initial handshake, resist a future quantum attacker.
> **[verify dates against signal.org/docs and the Signal blog]**

**Sec. 3.8 (gaps) / Sec. 4.4 — remove any wording that implies Signal or WhatsApp lack
authenticated encryption. Add this comparison table (new Table 2, in Sec. 4.4):**

| Property | WhatsApp | Signal | Our design |
|---|---|---|---|
| Message AEAD | AES-CBC + HMAC (authenticated) | AES-CBC + HMAC (authenticated) | AES-256-GCM (equivalent) |
| PQ initial handshake | no public deployment **[verify]** | PQXDH (2023) | PQXDH-style, ML-KEM-768 |
| PQ ratchet | no **[verify]** | SPQR (2025) | no — out of scope; Signal is ahead here |
| Sealed sender | no **[verify]** | yes | no — out of scope; Signal is ahead here |
| Prekey fetch rate limit | none observed [3] | **[verify in Prekey Pogo / Signal server code]** | per-requester bucket + per-target OPK budget (degrade, never refuse) |
| Signed-prekey rotation | ~monthly [3] | ~2 days [3] | ≤48 h + on-demand rotation when a session starts without an OTPK |
| One-time prekeys signed | no (X3DH: unsigned) | classic OPKs no, PQ OPKs yes **[verify]** | yes — a malicious server cannot plant an OPK it knows (found by our Tamarin model) |
| Key IDs | incrementing → fingerprinting [3] | incrementing **[verify]** | hash of public key |
| PFS-loss shown to user | no [3] | no **[verify]** | yes (`pfs_degraded` warning) |
| Local key at rest (Windows) | DPAPI chain, recoverable [1] | DPAPI/safeStorage chain, recoverable [2] | non-exportable TPM key (tested in red-team) |

Our claimed advantages over **both** apps are only the last six rows; we state openly that
Signal is stronger on PQ ratchet and sealed sender.

## 4. Narrowed scope (reviewer point 4) — replace Sec. 4.3 and 4.4 openings

**4.3 Part 1 (new first paragraph):**
> Part 1 is limited to **WhatsApp Web (in Chromium-based browsers) and WhatsApp Desktop on
> Windows**, using only the project's own test accounts and lab machines. It (a) recovers and
> decrypts locally stored messages from copies of the client's data, never launching the
> client, following the methods of Kim et al. [1]; and (b) passively observes our own clients'
> prekey refill and key-ID behaviour. We do **not** run a prekey-depletion attack against
> WhatsApp's servers; the attack is reproduced only against our own messenger (Part 2).
> Android/iOS, Signal Desktop and other apps are out of scope. Since mid-2025 WhatsApp Desktop
> for Windows is a WebView2 wrapper around WhatsApp Web (it replaced the UWP app analysed by
> Kim et al.), so both targets share one storage format; the UWP key chain (DPAPI → AES key-wrap
> → AES-GCM → PBKDF2) is discussed only as background for older installs.

**4.4 Part 2 (new first paragraph):**
> Part 2 implements a Signal-equivalent baseline (PQXDH-style handshake with ML-KEM-768, Double
> Ratchet, AES-256-GCM) and adds exactly **two named improvements**:
> (1) **prekey-exhaustion resistance** — rate-limited prekey fetches, a signed post-quantum
> last-resort prekey, on-demand signed-prekey rotation, hashed key IDs and a visible PFS-loss
> warning; and (2) **hardware-bound local key storage** — identity and database keys wrapped by a
> non-exportable TPM key, evaluated by running our own Part 1 tool against our messenger.
> Group messaging, sealed sender and a PQ ratchet are out of scope.

## 5. Threat model — replace Sec. 4.5 (reviewer point 5)

> **4.5 Threat model.** We consider six adversaries and state for each what it can do and
> whether it is in scope.
>
> 1. **Active network adversary (in scope).** A Dolev-Yao attacker on the links between clients
>    and the server: it can read, drop, delay, replay, reorder and inject messages. It cannot
>    break X25519, ML-KEM-768, Ed25519, SHA-256 or AES-GCM.
> 2. **Global passive adversary (out of scope).** An observer of *all* internet traffic doing
>    timing and volume correlation. We make **no** claim to hide who talks to whom from such an
>    adversary; that would need mixnets or cover traffic.
> 3. **Malicious server (in scope, with one assumption).** The server may serve forged or stale
>    bundles, withhold one-time prekeys, read all stored metadata and log requests. For
>    Improvement 1 we assume the rate limiter we deploy runs as written; clients still detect
>    a missing one-time prekey themselves and show the PFS-loss warning, which does not rely on
>    the server being honest.
> 4. **Attacker account (in scope).** A registered user who knows the victim's identifier and
>    requests prekey bundles at will — the Prekey Pogo adversary [3]. Includes an attacker with
>    many (Sybil) accounts.
> 5. **Endpoint adversary (partly in scope).** Holds an offline disk image of a powered-off or
>    locked device (in scope, Improvement 2). Live malware on an unlocked device and physical
>    attacks on the TPM are out of scope.
> 6. **Future quantum adversary (in scope for the handshake).** Records traffic now to decrypt
>    later; the ML-KEM component protects the initial key. Ratchet steps after the handshake
>    are classical only (Signal's SPQR covers this; we do not).
>
> **Metadata claims are therefore limited to:** (a) no device fingerprinting or device-age
> leakage through key IDs, and (b) no unbounded online-status probing through prekey refill.
> We do not claim to hide the social graph from the server or the network.

## 6. Sec. 4.7 — evaluation (replace with measurable tests)

> 1. **Formal analysis:** Tamarin model of the handshake including the last-resort path; lemmas
>    for key secrecy, mutual authentication, forward secrecy when a one-time prekey is used, and
>    that a session without one is always flagged `pfs_degraded`. ProVerif as a cross-check.
> 2. **Attack replay:** our Prekey Pogo simulator against our server with rate limiting off and
>    on — prekeys drained, time to depletion, sessions created without a one-time prekey,
>    denial-of-service success, fingerprinting accuracy.
> 3. **Costs:** handshake latency, bundle size (≈160 B classic vs ≈1.4 KB with ML-KEM), server
>    storage per device, rate-limiter overhead, per-message time and size.
> 4. **Red-team:** run the Part 1 tool on disk images of WhatsApp Web/Desktop and of our client;
>    report which keys and artifacts are recoverable from each.
