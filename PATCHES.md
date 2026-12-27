# Boundless patches

The `boundless` branch carries these patches on MIT krb5 1.22.5. Each is
required by Boundless's private Kerberos runtime (`runtime/`): Execution-owned
credentials in memory, and KDC traffic only through the caller's transport,
which authorizes every KDC as Access does.

## Initial ticket expiry at a new login

Boundless kerberos/worker.rs checks Credential::initial_ticket_expired
when opening another exchange. The exclusive KDC transport disables MIT's
automatic refresh. Keep the issued end time before freeing the initial
ticket and read the acquiring context's clock, including its KDC offset.
Match get_creds.c's strict unsigned ts_after comparison. Do not consult
the clock for an imported cache. Return clock errors directly, without
consulting a previous exchange's reply. No change to MIT renewal, I/O,
retry, cancellation or destruction. Exchanges retain their credential by Rc.

Regression coverage: the_initial_ticket_uses_mit_time_and_preserves_clock_errors,
runtime/test_interop.c (acquired and imported), and Boundless's
new_logins_reacquire_only_expired_initial_tickets against an owned KDC.
Retire when the private runtime can query this lifetime from upstream
without a retained timestamp or no longer shares initial credentials.

## Engine-selected KDC and acceptor refusals and typed runtime failures

W5-D12 (part of #67) distinguishes a peer's actual terminal KRB-ERROR from a
local native status with the same integer. AS give-up and saved-preauth-failure
returns select; the TGS decoder offers a candidate and its four terminal
returns promote it; the acceptor-error branch selects before deleting its
context. Every selected nonzero status reaches the runtime return without a
further exchange or code change. The exclusive send boundary discards a TGS
candidate before each exchange, so a consumed retry cannot become a later
local error's evidence. Every select and offer site passes upstream's
converted status (`k5_protocol_err_to_code`, 1.22.4), which is never zero: a
wire code of 0 or above `KRB_ERR_MAX` is the peer's refusal with status
`KRB5KRB_ERR_GENERIC` and its wire code.

The opaque reply slot lives outside native credentials and contexts. Context
copies borrow it; selection moves the code and e-text without allocating and
never reads e-data. The seven runtime entry points clear the slot before work.
The private Rust `check` alone constructs `ErrorReply`, using the callback's
addressed realm, and copies an empty text without reading its NULL pointer.
`finish` alone writes native status kinds and keeps allocation errors native.
Credential inputs, lifetime configuration, exchange state and security-layer
offers have typed errors; Display includes no peer text.

Regression evidence is in `runtime/reply_tests.rs`: final AS refusal surviving
failed credential destruction; PREAUTH_REQUIRED followed by local failure;
saved preauth fallback; TGS retry selection and candidate discard; acceptor
refusal surviving context deletion; codes outside the protocol range (AS,
acceptor, a consumed and a final TGS reply); typed inputs,
offers and state; cross-call clearing; fixed Display. The existing final-keytab
refusal test in `runtime/keytab_retry_tests.rs` keeps its one-exchange assertion
and now checks the selected AS reply. The raw-context replica tests stay intact.

| Patch | Why | Regression |
| --- | --- | --- |
| Own Kerberos contexts, memory credentials and exclusive KDC transport | A runtime context sends KDC requests only through its callback and never reads a default cache, keytab, profile or plugin; credentials are imported from memory. Upstream `k5_sendto` locates KDCs before it calls its ordinary pre-send hook, and goes on to native network I/O when the hook supplies no reply. The private hook is called before discovery and owns the result of the exchange: its answer or its failure is final, with no native fallback | `runtime/test_interop.c` with `runtime/test_interop.py`; Boundless `protocols::kerberos` tests against an owned KDC |
| Rename kadm5's local master key to `kadm5_master_keyblock` | The interop fixture links `kdb5_util` statically. Upstream `kdb5_util.c` and libkadm5srv's `server_kdb.c` each define `master_keyblock`, and fixture setup reaches the server initializer, so the static link fails without the rename. It is outside the Server's linked closure | `runtime/test_interop.py` links the static `kdb5_util` and passes on 1.22.3 on Linux: keytab, frozen ccache, mutual GSS, cached service ticket, integrity, confidentiality, replay, MIC and exclusive KDC failure |
| Rename project integration to Boundless | The configure switch and symbols name the project | Builds |
| Build the private Kerberos runtime on Windows without native cache loading | The Windows build has the same isolation | Windows build |
| Password sources, forwardable tickets, SPNEGO initiators and requested delegation | An initial ticket can be requested with a password; a ticket is forwardable only when the caller asks; `gss_spnego_initiator_cred` gives SPNEGO the explicit credential, since a private runtime has no default credentials for it to acquire; an exchange chooses Kerberos or SPNEGO, and delegates only when asked, failing when it cannot | Boundless `independent_acceptor_takes_password_tickets_spnego_and_permitted_delegation` against an owned KDC and python-gssapi |

## GSS-API major status, delegation and protection statuses (Boundless batch C)

`take_gss` and the runtime's other GSS-API checks returned the minor status,
or EPROTO when it is 0, and dropped the major status. MIT reports several
peer-token faults with a zero minor: `GSS_S_BAD_SIG` for an integrity-only
Wrap token whose checksum fails (`unwrap.c:342-346`, `:383` zeroes the minor),
`GSS_S_DEFECTIVE_TOKEN` for a token that is not a Wrap token (`unwrap.c:296`,
`:337`) or a malformed AP-REP (`init_sec_context.c:762-764`, `:781-783`), and
SPNEGO's undecodable reply (`spnego_mech.c:3543-3560`); the supplementary
duplicate, old, unsequenced and gap bits were lost the same way. Boundless
then could not tell a forged or malformed peer token from an opaque local
status. Every failed GSS-API call now also leaves its major and minor status
in `imk_status`, through one helper, `gss_failed`; the return value is
unchanged. `check` still reads the engine-selected reply slot first, so a
KRB-ERROR stays `PeerRejected`; otherwise a nonzero major is `Error::Gss`.

Delegation asked for and not obtained has its own status,
`IMK_STATUS_DELEGATION` (`Error::DelegationUnavailable`). Upstream MIT drops
a delegation `krb5_fwd_tgt_creds` cannot give and continues
(`init_sec_context.c:285-289`), returning COMPLETE without
`GSS_C_DELEG_FLAG`; OpenSSH and curl carry on the same way, since neither
checks the returned flags. The runtime's refusal is Boundless's own rule
(delegate only when asked, failing when it cannot, above). For Kerberos it is
now checked on the first `gss_init_sec_context` call, where MIT already
reports the dropped flag (`ret_flags` from `ctx->gss_flags`,
`init_sec_context.c:653-654`), so nothing is sent; SPNEGO's first call does
not settle the inner flags, so it stays checked at completion. A peer
message whose protection differs from the negotiated one has
`IMK_STATUS_PROTECTION` (`Error::Protection`). A delegation granted
unasked, and the other required flags, stay EPROTO: MIT's contract rules
them out (`init_sec_context.c:546-553`).

Regressions, `runtime/reply_tests.rs`:
`a_delegation_the_credential_cannot_give_fails_before_its_token_is_sent`
(a cache without a forwardable TGT; before, the first token was returned and
the exchange failed only at completion with a native status) and
`a_peer_token_gss_refuses_keeps_its_major_status` (a token that is not an
AP-REP is `Error::Gss` with routine `GSS_S_DEFECTIVE_TOKEN`; before,
`Native(EPROTO)`). The test that a consumed KRB-ERROR is not promoted to a
refusal accepts either local answer, `Error::Native` or `Error::Gss`, since a
failed GSS-API call carries its statuses. A zero KRB-ERROR code is no longer a
local failure: since the 1.22.5 rebuild it converts to a nonzero status and is
selected like any other code (below).
Boundless's real-KDC tests drive BAD_SIG and DEFECTIVE_TOKEN through unwrap.

## KDC reply capacity (W11d)

The caller's transport owns the configured reply ceiling. The Rust callback
and C bridge retain only the native krb5_data unsigned 32-bit length capacity,
checking before allocation or narrowing. Their independent 16 MiB ceilings
previously refused a reply admitted by the caller.
`a_large_kdc_reply_reaches_the_native_message_parser` passes a 17 MiB reply
through both bridges and checks MIT's message-type classification. Boundless
checks announced KDC lengths against body_read_maximum_bytes before allocation.

## Keytab acquisition retries the primary only after a replica (#358)

Retired by 1.22.4: upstream `e60ee1e5b` (from `362121cf2`, ticket 9314) makes
the same one-line change, and the fork no longer changes `gic_keytab.c`. The
regressions below stay; they check the one-exchange result the exclusive
transport relies on. The record of the defect follows.

`krb5_get_init_creds_keytab` retries a failed acquisition against the primary
KDC "if the reply did not come from the primary kdc", but upstream tests
`!k5_kdclist_any_replicas` (gic_keytab.c:316 at 1.22.2 and 1.22.3, unchanged on master),
a predicate `locate_kdc.c:971-1010` defines positively; the password path
(`get_in_tkt.c:2031-2037`) retries on the positive test. A runtime context's
exclusive transport returns before KDC location (`sendto_kdc.c:468-480`), so
no replica is ever recorded and every final refusal ran a second AS exchange
through the caller's transport. A second refusal could replace the original
refusal; an unreachable or unresolvable retry already restored it
(gic_keytab.c:326). The
condition now matches its comment and the password path.

Regressions, `runtime/keytab_retry_tests.rs`:

- `a_final_keytab_refusal_makes_one_exchange_and_keeps_its_error`: a scripted
  exclusive transport answers CLIENT_REVOKED, then POLICY. One exchange and
  CLIENT_REVOKED; before, two exchanges and POLICY.
- `an_unavailable_kdc_ends_keytab_acquisition_after_one_attempt`: a failed
  transport is `KRB5_KDC_UNREACH` after one attempt (the early exit).
- Through krb5's own KDC location with loopback UDP KDCs (Unix):
  `a_refusal_from_the_primary_is_not_retried` (before, two exchanges),
  `a_refusal_from_a_replica_is_retried_once_with_the_primary` (before, no
  retry and the replica's refusal), and
  `an_unreachable_primary_keeps_the_replica_refusal` (both KDCs owned; the
  existing receive hook reports the primary's answer as `KRB5_KDC_UNREACH`,
  and the replica's saved refusal is restored).

### Bound private learned credentials and count the runtime AP-REQ before allocating

The private runtime seals its MEMORY cache after import or initial acquisition. The locked store declines further copies after 128 learned entries. Upstream appends each store, including optional service and cross-realm stores whose callers continue to use the acquired credential on store failure. Count allocations until cache reset, including removed entries whose nodes still exist.

The runtime Kerberos initiator checks the counted DER and exact outer mechanism framing before the DER encoder allocates. Upstream narrows the DER size to krb5_data and the framed length to an unsigned int. On refusal the runtime reply supplies the measured and maximum length through either GSS initiator, including SPNEGO's generic error. `counted_ap_req_refuses_before_the_bridge_copies_direct_and_spnego_steps` checks refusal and a fitting control through the real bridge.

The `test-support` feature lets Boundless select a small ceiling at that same
check. `ssh_open_reports_the_native_ap_req_limit_before_sending_a_token`
checks that the real native refusal survives the SSH opening without enqueueing
a token. The default Step still uses `u32::MAX`.


- The private Rust transport adapter accepts a reply owner that lives through
  the existing copy into C storage. Previously the Rust callback could only
  return a vector, so ownership accounting dropped before the bridge copied
  the backing. The Boundless Worker transport test exercises this path.
- The Windows private export list includes the checked AP-REQ calls used
  across the MIT GSSAPI and krb5 DLLs, matching the Unix export list.
- The C interop fixture supplies the same `UINT32_MAX` Step ceiling as the
  production Rust bridge and keeps the private reply slot alive through the
  credentials that borrow it. Both Step calls use the checked C ABI. The
  fixture exercises mutual authentication, the cached service ticket,
  integrity and confidentiality in both directions, replay rejection and MIC
  against an owned MIT KDC.

## Rebuild on 1.22.5

The first-parent commits of the 1.22.3 `boundless` were replayed with
`git cherry-pick -x` onto `krb5-1.22.5-final` and merged with `-s ours` into
the previous `boundless`, so earlier pins stay reachable.

- Retired: the `gic_keytab.c` change of "Keytab acquisition retries the
  primary only after a replica"; 1.22.4 carries it (above). Its commit now
  adds only the runtime regressions.
- Conflict: "Carry engine-selected Kerberos refusals through runtime
  ownership" met 1.22.4 `f6a6a2ae5` (ticket 9310), which converts every
  received KRB-ERROR code through `k5_protocol_err_to_code`: 0 and codes
  above 127 become `KRB5KRB_ERR_GENERIC`. The AS give-up, AS retry and AP
  selections take the converted status, and the AS cleanup compares with it.
  TGS already offered upstream's converted `retval`. `move_selection`'s
  zero-status guard is removed: no site passes zero any more.
  Effect by exchange: on AS, only the wire code 1765328384, whose sum with the
  table base was 0, changes: 1.22.3 continued the loop on it; now it is
  selected when MIT gives up. On AP, codes 0 and 1765328384 failed locally
  with status 0; now they are selected acceptor refusals. On TGS, 1765328384
  was not offered; now it is offered like every other reply and selected only
  when it ends the exchange. Other codes keep their selection; only the
  native status value changes. Regressions in `runtime/reply_tests.rs`.
- Every other commit applied unchanged.

1.22.4 and 1.22.5 changes the runtime links and that can change what Boundless
observes, checked present in this tree:

- `d04a0fbab` (ticket 9312): `g_seqstate_check` empties the replay window
  instead of an undefined shift after a sequence gap of 63 or more. The
  runtime reaches it through unwrap and MIC verification. The gap token's
  major status is unchanged and the runtime already refuses any
  non-complete major; replay detection after such a gap is now defined.
  Upstream's `t_seqstate` case covers it.
- `f6a6a2ae5`: above.

Linked but not established as exercised by the runtime: `5e6636d8c` (MIC with
IOV), `b8e754044` (recursive authdata lookup). `8773417d0` limits the
hierarchical walk in `krb5_walk_realm_tree`. Its callers are the KDC's TGS
handling (`do_tgs_req.c`) and, in the library, transited-realm checks of a
received ticket (`chk_trans.c`, from `rd_req_dec.c` and `srv_dec_tkt.c`); the
runtime's TGS client takes its path from `k5_client_realm_path`, which does
not walk the hierarchy. `a96beba39` (SPNEGO mechTypes
limit) is on the acceptor path; the runtime only initiates. Keytab reader
fixes `8a73d25ec` and `f4e9983f8` are in the FILE keytab; the runtime imports
through `krb5_kt_import_memory`. KDC, kadmin and kpasswd fixes reach only the
owned test KDC.

Validation: recorded with the Boundless pin commit.

## Rebuild on 1.22.3

The patches were replayed with `git cherry-pick -x` onto `krb5-1.22.3-final`
and merged with `-s ours` into the previous `boundless`, so earlier pins stay
reachable. None conflicted.

Dropped: "Preserve string pointer constness with current glibc"
(`1b1531fb3`). Upstream `ce43a13c1`, in 1.22.3, makes the same `strchr`
results const in `expand_path.c` and `locate_kdc.c`.

The keytab retry inversion above was fixed upstream in 1.22.4 (ticket 9314).

## Auth-only SASL offers (Boundless #3214)

The private SASL client previously rejected the JDK provider's default
65536-byte receive size when only authentication was offered. MIT has no
such SASL policy. After unwrap and the length and layer checks, accept this
unused size for auth-only. Still send zero, never change the selected layer,
and retain the nonzero and wrap-limit checks for protected traffic.
security_layer_offers_are_typed checks the JDK case, zero, mixed offers,
missing layers, short offers and both protected zero sizes. Boundless uses
SaslExchange::step across its SASL GSSAPI drivers, including Kafka. Only
this rejection changes. Cancellation, timeout, retry and close stay with
their existing owners. Reassess if the JDK or the SASL owner changes.

## Initial reply decryption (Boundless #3115)

MIT 1.22.5 returns BAD_INTEGRITY from several operations. Boundless's
Kerberos worker needs to identify the final AS reply decryption failure
without inferring a bad password or inventing a KRB-ERROR. Mark only the
last krb5_kdc_rep_decrypt_proc in decrypt_as_reply in the private reply
slot. Clear the mark before another exchange or operation. A selected
KRB-ERROR still takes precedence. The credential wrapper reports the
specific failure only with that mark and the matching native status.
Upstream's preauth-key fallback, acquisition retries, error returns, KDC
transport, cancellation, timeout and close paths do not change.

as_reply_decryption_is_distinct_from_a_selected_error_of_the_same_number
checks undecipherable AS replies for password and keytab and an actual AS
refusal 31. a_saved_preauth_failure_is_selected_after_its_fallback_fails
covers refusal 24. Recheck the final attempt and slot lifetime at every
MIT upgrade, and retire this marker if MIT supplies equivalent evidence.
