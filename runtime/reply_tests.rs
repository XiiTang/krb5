use super::test_support::*;
use super::*;
use std::cell::Cell;

const BASE: i32 = -1_765_328_384;
fn scripted(source: Source<'_>, replies: Vec<Vec<u8>>) -> (Result<Credential>, Rc<Cell<usize>>) {
    let count = Rc::new(Cell::new(0));
    let seen = count.clone();
    let mut replies = replies.into_iter();
    let credential = Credential::new(
        "user@TEST",
        "TEST",
        source,
        false,
        Box::new(move |realm, request| {
            assert_eq!(realm, b"TEST");
            assert!(!request.is_empty());
            seen.set(seen.get() + 1);
            replies.next().map(Zeroizing::new).ok_or(())
        }),
    );
    (credential, count)
}
fn password() -> Source<'static> {
    Source::Password {
        password: b"password",
        initial_ticket_lifetime_seconds: 600,
    }
}
fn peer(error: Error, code: i32, exchange: ReplyExchange) -> ErrorReply {
    let Error::PeerRejected(reply) = error else {
        panic!("expected peer refusal, got {error:?}")
    };
    assert_eq!(reply.code(), code);
    assert_eq!(reply.exchange(), &exchange);
    reply
}
#[test]
fn a_final_as_refusal_is_selected_and_outlives_the_failed_credential() {
    let (result, count) = scripted(
        password(),
        vec![krb_error(18, Some(b"revoked"), Some(b"SECRET"))],
    );
    let reply = peer(
        result.err().unwrap(),
        18,
        ReplyExchange::As {
            realm: (*b"TEST").into(),
        },
    );
    assert_eq!(reply.text(), b"revoked");
    assert_eq!(count.get(), 1);
}
#[test]
fn preauth_required_then_a_local_failure_stays_native() {
    let (result, count) = scripted(
        password(),
        vec![krb_error(25, None, Some(&method_data(&[9999])))],
    );
    assert_eq!(result.err(), Some(Error::Native(BASE + 210)));
    assert_eq!(count.get(), 1);
}
#[test]
fn a_saved_preauth_failure_is_selected_after_its_fallback_fails() {
    let md = method_data(&[2]);
    let (result, count) = scripted(
        password(),
        vec![
            krb_error(25, None, Some(&md)),
            krb_error(24, None, Some(&md)),
        ],
    );
    peer(
        result.err().unwrap(),
        24,
        ReplyExchange::As {
            realm: (*b"TEST").into(),
        },
    );
    assert_eq!(count.get(), 2);
}
#[test]
fn a_consumed_tgs_retry_selects_the_final_reply() {
    let cache = ccache(&["krbtgt/TEST@TEST"]);
    let (credential, count) = scripted(
        Source::Ccache(&cache),
        vec![krb_error(7, None, None), krb_error(12, None, None)],
    );
    let result = credential
        .unwrap()
        .exchange("host/a.test@TEST")
        .unwrap()
        .step(&[]);
    let reply = peer(
        result.err().unwrap(),
        12,
        ReplyExchange::Tgs {
            realm: (*b"TEST").into(),
        },
    );
    assert!(reply.text().is_empty());
    assert_eq!(count.get(), 2);
}
#[test]
fn a_consumed_tgs_reply_outside_the_protocol_range_leaves_the_final_reply() {
    let cache = ccache(&["krbtgt/TEST@TEST"]);
    let (credential, count) = scripted(
        Source::Ccache(&cache),
        vec![
            krb_error(OUT_OF_RANGE, None, None),
            krb_error(12, None, None),
        ],
    );
    let result = credential
        .unwrap()
        .exchange("host/a.test@TEST")
        .unwrap()
        .step(&[]);
    peer(
        result.err().unwrap(),
        12,
        ReplyExchange::Tgs {
            realm: (*b"TEST").into(),
        },
    );
    assert_eq!(count.get(), 2);
}
#[test]
fn a_final_tgs_reply_outside_the_protocol_range_is_selected() {
    let cache = ccache(&["krbtgt/TEST@TEST"]);
    let (credential, count) = scripted(
        Source::Ccache(&cache),
        vec![
            krb_error(7, None, None),
            krb_error(OUT_OF_RANGE, None, None),
        ],
    );
    let result = credential
        .unwrap()
        .exchange("host/a.test@TEST")
        .unwrap()
        .step(&[]);
    peer(
        result.err().unwrap(),
        OUT_OF_RANGE as i32,
        ReplyExchange::Tgs {
            realm: (*b"TEST").into(),
        },
    );
    assert_eq!(count.get(), 2);
}
#[test]
fn a_consumed_tgs_reply_is_not_promoted_for_a_later_local_failure() {
    let cache = ccache(&["krbtgt/TEST@TEST"]);
    let (credential, count) = scripted(
        Source::Ccache(&cache),
        vec![krb_error(40, Some(b"first"), None), vec![0; 8]],
    );
    let result = credential
        .unwrap()
        .exchange("host/a.test@TEST")
        .unwrap()
        .step(&[]);
    local_failure(&result);
    assert_eq!(count.get(), 2);
}
/// A failure no KRB-ERROR selection explains: a native status or the GSS-API
/// call's own statuses, never a peer refusal.
fn local_failure<T: std::fmt::Debug>(result: &Result<T>) {
    assert!(
        matches!(result, Err(Error::Native(_) | Error::Gss { .. })),
        "{result:?}"
    );
}
fn local_credential(cache: &[u8]) -> Credential {
    Credential::new(
        "user@TEST",
        "TEST",
        Source::Ccache(cache),
        false,
        Box::new(|_, _| panic!("no KDC exchange")),
    )
    .unwrap()
}
#[test]
fn an_acceptor_refusal_survives_its_context_deletion() {
    let credential = local_credential(&ccache(&["host/a.test@TEST"]));
    let mut exchange = credential.exchange("host/a.test@TEST").unwrap();
    assert!(!exchange.step(&[]).unwrap().0.is_empty());
    peer(
        exchange
            .step(&gss_error_token(krb_error(36, None, None)))
            .unwrap_err(),
        36,
        ReplyExchange::Ap,
    );
}
/// 1765328384 is the one wire code whose sum with the error-table base is 0;
/// MIT converts it, like 0 and every code above 127, to KRB5KRB_ERR_GENERIC.
const OUT_OF_RANGE: u32 = 1765328384;
#[test]
fn an_as_code_outside_the_protocol_range_is_the_kdcs_refusal() {
    let (result, count) = scripted(
        password(),
        vec![krb_error(OUT_OF_RANGE, Some(b"first"), None), vec![0; 8]],
    );
    peer(
        result.err().unwrap(),
        OUT_OF_RANGE as i32,
        ReplyExchange::As {
            realm: (*b"TEST").into(),
        },
    );
    assert_eq!(count.get(), 1);
}
#[test]
fn an_acceptor_error_code_outside_the_protocol_range_is_a_refusal() {
    for code in [0, OUT_OF_RANGE] {
        let credential = local_credential(&ccache(&["host/a.test@TEST"]));
        let mut exchange = credential.exchange("host/a.test@TEST").unwrap();
        assert!(!exchange.step(&[]).unwrap().0.is_empty());
        let result = exchange.step(&gss_error_token(krb_error(code, None, None)));
        peer(result.unwrap_err(), code as i32, ReplyExchange::Ap);
    }
}
#[test]
fn credential_inputs_are_typed() {
    let kt = keytab();
    let cases = [
        (
            "user@OTHER",
            Source::Ccache(&[]),
            Error::Credential(CredentialInput::Principal),
        ),
        (
            "user@TEST",
            Source::Ccache(&[5, 4, 0]),
            Error::Credential(CredentialInput::Ccache),
        ),
        (
            "user@TEST",
            Source::Keytab {
                bytes: &[5, 2, 0, 0, 0, 1],
                initial_ticket_lifetime_seconds: 600,
            },
            Error::Credential(CredentialInput::Keytab),
        ),
        (
            "user@TEST",
            Source::Password {
                password: b"",
                initial_ticket_lifetime_seconds: 600,
            },
            Error::Credential(CredentialInput::Password),
        ),
        (
            "user@TEST",
            Source::Password {
                password: b"pa\0ss",
                initial_ticket_lifetime_seconds: 600,
            },
            Error::Credential(CredentialInput::Password),
        ),
        (
            "user@TEST",
            Source::Keytab {
                bytes: &kt,
                initial_ticket_lifetime_seconds: 0,
            },
            Error::Configuration(ConfigurationFault::LifetimeRange),
        ),
    ];
    for (principal, source, error) in cases {
        assert_eq!(
            Credential::new(
                principal,
                "TEST",
                source,
                false,
                Box::new(|_, _| panic!("no KDC exchange"))
            )
            .err(),
            Some(error)
        );
    }
}
#[test]
fn a_later_call_never_reads_an_earlier_selection() {
    let cache = ccache(&["krbtgt/TEST@TEST"]);
    let (credential, count) = scripted(
        Source::Ccache(&cache),
        vec![krb_error(7, None, None), krb_error(12, None, None)],
    );
    let credential = credential.unwrap();
    peer(
        credential
            .exchange("host/a.test@TEST")
            .unwrap()
            .step(&[])
            .unwrap_err(),
        12,
        ReplyExchange::Tgs {
            realm: (*b"TEST").into(),
        },
    );
    let result = credential
        .exchange_with("host/b.test@TE/ST", Mechanism::Kerberos, false)
        .and_then(|mut e| e.step(&[]));
    local_failure(&result);
    assert_eq!(count.get(), 2);
}
#[test]
fn security_layer_offers_are_typed() {
    for (bytes, maximum) in [
        ([1, 0, 0, 0], 0),
        ([1, 1, 0, 0], 65536),
        ([3, 1, 0, 0], 65536),
    ] {
        assert_eq!(offer(SecurityLayer::AuthOnly, &bytes), Ok((1, maximum)));
    }
    for (layer, bytes, error) in [
        (
            SecurityLayer::Integrity,
            &b"\x02\0\0\0"[..],
            OfferFault::Size,
        ),
        (
            SecurityLayer::Integrity,
            &b"\x01\0\0\0"[..],
            OfferFault::Unoffered(SecurityLayer::Integrity),
        ),
        (
            SecurityLayer::Confidentiality,
            &b"\x04\0\0\0"[..],
            OfferFault::Size,
        ),
        (
            SecurityLayer::AuthOnly,
            &b"\x02\x01\0\0"[..],
            OfferFault::Unoffered(SecurityLayer::AuthOnly),
        ),
        (
            SecurityLayer::AuthOnly,
            &b"\x01\0\0"[..],
            OfferFault::Length,
        ),
    ] {
        assert_eq!(offer(layer, bytes), Err(error));
    }
}
#[test]
fn protection_before_finish_is_invalid_state() {
    let credential = local_credential(&ccache(&["host/a.test@TEST"]));
    assert_eq!(
        credential
            .sasl_exchange(
                "host/a.test@TEST",
                SecurityLayer::Integrity,
                Zeroizing::new(String::new())
            )
            .unwrap()
            .protection(),
        Err(Error::InvalidState)
    );
}
#[test]
fn display_names_no_peer_text() {
    let (result, _) = scripted(
        password(),
        vec![krb_error(18, Some(b"revoked"), Some(b"SECRET"))],
    );
    assert_eq!(
        result.err().unwrap().to_string(),
        "the peer rejected the Kerberos exchange"
    );
}
#[test]
fn a_delegation_the_credential_cannot_give_fails_before_its_token_is_sent() {
    // The cache holds a service ticket and no forwardable TGT; MIT drops the
    // delegation and reports it on the first call.
    let credential = local_credential(&ccache(&["host/a.test@TEST"]));
    let result = credential
        .exchange_with("host/a.test@TEST", Mechanism::Kerberos, true)
        .and_then(|mut exchange| exchange.step(&[]));
    assert_eq!(result.err(), Some(Error::DelegationUnavailable));
}
#[test]
fn a_peer_token_gss_refuses_keeps_its_major_status() {
    let credential = local_credential(&ccache(&["host/a.test@TEST"]));
    let mut exchange = credential.exchange("host/a.test@TEST").unwrap();
    assert!(!exchange.step(&[]).unwrap().0.is_empty());
    // Not an AP-REP: MIT answers GSS_S_DEFECTIVE_TOKEN.
    let result = exchange.step(&[0x60, 0x03, 0x06, 0x01, 0x00]);
    let Err(Error::Gss { major, .. }) = result else {
        panic!("{result:?}")
    };
    // RFC 2744 section 3.9.1: the routine error is bits 16-23.
    assert_eq!((major >> 16) & 0xff, 9, "{major:#x}");
}

#[test]
fn counted_ap_req_refuses_before_the_bridge_copies_direct_and_spnego_steps() {
    let credential = local_credential(&ccache(&["host/a.test@TEST"]));
    for mechanism in [Mechanism::Kerberos, Mechanism::Spnego] {
        let mut exchange = credential
            .exchange_with("host/a.test@TEST", mechanism, false)
            .unwrap();
        let error = exchange.step_at_limit(&[], 128).unwrap_err();
        assert!(matches!(error, Error::FrameLimit { maximum: 128, observed } if observed > 128));
        let mut fitting = credential
            .exchange_with("host/a.test@TEST", mechanism, false)
            .unwrap();
        assert!(!fitting.step(&[]).unwrap().0.is_empty());
    }
}

/// A single AS-REP without a preauthentication exchange. The ticket is
/// opaque and the encrypted reply has a valid shape but fails integrity.
fn unreadable_as_reply() -> Vec<u8> {
    let realm = || der(0x1b, b"TEST");
    let principal = |kind, names: &[&[u8]]| {
        let names = names
            .iter()
            .flat_map(|name| der(0x1b, name))
            .collect::<Vec<_>>();
        der(
            0x30,
            &[explicit(0, integer(kind)), explicit(1, der(0x30, &names))].concat(),
        )
    };
    let encrypted = || {
        der(
            0x30,
            &[
                explicit(0, integer(18)),
                explicit(1, integer(1)),
                explicit(2, der(4, &[0; 64])),
            ]
            .concat(),
        )
    };
    let ticket = der(
        0x61,
        &der(
            0x30,
            &[
                explicit(0, integer(5)),
                explicit(1, realm()),
                explicit(2, principal(2, &[b"krbtgt", b"TEST"])),
                explicit(3, encrypted()),
            ]
            .concat(),
        ),
    );
    der(
        0x6b,
        &der(
            0x30,
            &[
                explicit(0, integer(5)),
                explicit(1, integer(11)),
                explicit(3, realm()),
                explicit(4, principal(1, &[b"user"])),
                explicit(5, ticket),
                explicit(6, encrypted()),
            ]
            .concat(),
        ),
    )
}

#[test]
fn as_reply_decryption_is_distinct_from_a_selected_error_of_the_same_number() {
    let (result, count) = scripted(password(), vec![unreadable_as_reply()]);
    assert_eq!(result.err(), Some(Error::AsReplyDecryption));
    assert_eq!(count.get(), 1);
    let (result, count) = acquire(vec![Ok(unreadable_as_reply())]);
    assert_eq!(result.err(), Some(Error::AsReplyDecryption));
    assert_eq!(count, 1);
    let (result, count) = scripted(password(), vec![krb_error(31, None, None)]);
    peer(
        result.err().unwrap(),
        31,
        ReplyExchange::As {
            realm: (*b"TEST").into(),
        },
    );
    assert_eq!(count.get(), 1);
}
