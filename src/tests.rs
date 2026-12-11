use super::bodystructure::BodyStructParser;
use crate::rfc3501::body::{MessageSection, SectionPath};
use crate::rfc3501::body_structure::BodyStructure;
use crate::rfc3501::{
    AttributeValue, Capability, MailboxDatum, MailboxListData, NameAttribute, Outcome,
    ResponseCode, Status, StatusAttribute,
};
use crate::rfc4314::{Acl, AclEntry, AclRight, ListRights, MyRights};
use crate::Response;
use std::borrow::Cow;
use std::num::NonZeroUsize;

#[test]
fn test_mailbox_data_response() {
    match Response::parse(b"* LIST (\\HasNoChildren) \".\" INBOX.Tests\r\n") {
        Ok((_, Response::MailboxData(_))) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

/// Test that the name attributes in [RFC 3501 Section 7.2.2](https://datatracker.ietf.org/doc/html/rfc3501#section-7.2.2)
/// and extensions can be parsed.
#[test]
fn test_name_attributes() {
    match Response::parse(
        b"* LIST (\\Noinferiors \\Noselect \\Marked \\Unmarked \\All \\Archive \\Drafts \\Flagged \\Junk \\Sent \\Trash \\Foobar) \".\" INBOX.Tests\r\n",
    ) {
        Ok((
            _,
            Response::MailboxData(MailboxDatum::List(MailboxListData {
                name_attributes, ..
            })),
        )) => {
            assert_eq!(
                name_attributes,
                vec![
                    // RFC 3501
                    NameAttribute::NoInferiors,
                    NameAttribute::NoSelect,
                    NameAttribute::Marked,
                    NameAttribute::Unmarked,
                    // RFC 6154
                    NameAttribute::All,
                    NameAttribute::Archive,
                    NameAttribute::Drafts,
                    NameAttribute::Flagged,
                    NameAttribute::Junk,
                    NameAttribute::Sent,
                    NameAttribute::Trash,
                    // Extensions not supported by this crate
                    NameAttribute::Extension(Cow::Borrowed("\\Foobar")),
                ]
            );
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_list_name_quoted_or_literal() {
    for response in [
        &b"* LIST () \".\" \"INBOX.Say \\\"Hi\\\" \\\\ Bye\"\r\n"[..],
        b"* LIST () \".\" {20}\r\nINBOX.Say \"Hi\" \\ Bye\r\n",
    ] {
        match Response::parse(response) {
            Ok((_, Response::MailboxData(MailboxDatum::List(MailboxListData { name, .. })))) => {
                assert_eq!(name, "INBOX.Say \"Hi\" \\ Bye");
            }
            rsp => panic!("unexpected response {rsp:?}"),
        }
    }
}

/// Test the ACL response from RFC 4314/2086
#[test]
fn test_acl_response() {
    match Response::parse(b"* ACL INBOX user lrswipkxtecdan\r\n") {
        Ok((_, Response::Acl(_))) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_acl_attributes() {
    // no rights
    match Response::parse(b"* ACL INBOX\r\n") {
        Ok((_, Response::Acl(acl))) => {
            assert_eq!(
                acl,
                Acl {
                    mailbox: Cow::Borrowed("INBOX"),
                    acls: vec![],
                }
            )
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }

    // one right pair
    match Response::parse(b"* ACL INBOX user lrswipkxtecdan\r\n") {
        Ok((_, Response::Acl(acl))) => {
            assert_eq!(
                acl,
                Acl {
                    mailbox: Cow::Borrowed("INBOX"),
                    acls: vec![AclEntry {
                        identifier: Cow::Borrowed("user"),
                        rights: vec![
                            AclRight::Lookup,
                            AclRight::Read,
                            AclRight::Seen,
                            AclRight::Write,
                            AclRight::Insert,
                            AclRight::Post,
                            AclRight::CreateMailbox,
                            AclRight::DeleteMailbox,
                            AclRight::DeleteMessage,
                            AclRight::Expunge,
                            AclRight::OldCreate,
                            AclRight::OldDelete,
                            AclRight::Administer,
                            AclRight::Annotation,
                        ],
                    },],
                }
            )
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }

    // with custom rights
    match Response::parse(b"* ACL INBOX user lr0123\r\n") {
        Ok((_, Response::Acl(acl))) => {
            assert_eq!(
                acl,
                Acl {
                    mailbox: Cow::Borrowed("INBOX"),
                    acls: vec![AclEntry {
                        identifier: Cow::Borrowed("user"),
                        rights: vec![
                            AclRight::Lookup,
                            AclRight::Read,
                            AclRight::Custom('0'),
                            AclRight::Custom('1'),
                            AclRight::Custom('2'),
                            AclRight::Custom('3'),
                        ],
                    },],
                }
            )
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }

    // multiple right pairs
    match Response::parse(b"* ACL INBOX user lrswipkxtecdan user2 lr\r\n") {
        Ok((_, Response::Acl(acl))) => {
            assert_eq!(
                acl,
                Acl {
                    mailbox: Cow::Borrowed("INBOX"),
                    acls: vec![
                        AclEntry {
                            identifier: Cow::Borrowed("user"),
                            rights: vec![
                                AclRight::Lookup,
                                AclRight::Read,
                                AclRight::Seen,
                                AclRight::Write,
                                AclRight::Insert,
                                AclRight::Post,
                                AclRight::CreateMailbox,
                                AclRight::DeleteMailbox,
                                AclRight::DeleteMessage,
                                AclRight::Expunge,
                                AclRight::OldCreate,
                                AclRight::OldDelete,
                                AclRight::Administer,
                                AclRight::Annotation,
                            ],
                        },
                        AclEntry {
                            identifier: Cow::Borrowed("user2"),
                            rights: vec![AclRight::Lookup, AclRight::Read],
                        },
                    ],
                }
            )
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }

    // quoted mailbox
    match Response::parse(b"* ACL \"My folder\" user lrswipkxtecdan\r\n") {
        Ok((_, Response::Acl(acl))) => {
            assert_eq!(
                acl,
                Acl {
                    mailbox: Cow::Borrowed("My folder"),
                    acls: vec![AclEntry {
                        identifier: Cow::Borrowed("user"),
                        rights: vec![
                            AclRight::Lookup,
                            AclRight::Read,
                            AclRight::Seen,
                            AclRight::Write,
                            AclRight::Insert,
                            AclRight::Post,
                            AclRight::CreateMailbox,
                            AclRight::DeleteMailbox,
                            AclRight::DeleteMessage,
                            AclRight::Expunge,
                            AclRight::OldCreate,
                            AclRight::OldDelete,
                            AclRight::Administer,
                            AclRight::Annotation,
                        ],
                    },],
                }
            )
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }

    // quoted identifier
    match Response::parse(b"* ACL Trash \"user name\" lrswipkxtecdan\r\n") {
        Ok((_, Response::Acl(acl))) => {
            assert_eq!(
                acl,
                Acl {
                    mailbox: Cow::Borrowed("Trash"),
                    acls: vec![AclEntry {
                        identifier: Cow::Borrowed("user name"),
                        rights: vec![
                            AclRight::Lookup,
                            AclRight::Read,
                            AclRight::Seen,
                            AclRight::Write,
                            AclRight::Insert,
                            AclRight::Post,
                            AclRight::CreateMailbox,
                            AclRight::DeleteMailbox,
                            AclRight::DeleteMessage,
                            AclRight::Expunge,
                            AclRight::OldCreate,
                            AclRight::OldDelete,
                            AclRight::Administer,
                            AclRight::Annotation,
                        ],
                    },],
                }
            )
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

/// Test the LISTRIGHTS response from RFC 4314/2086
#[test]
fn test_list_rights_response() {
    match Response::parse(b"* LISTRIGHTS INBOX user lkxca r s w i p t e d n\r\n") {
        Ok((_, Response::ListRights(_))) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_list_rights_attributes() {
    // no required/always rights, and no optional rights
    match Response::parse(b"* LISTRIGHTS INBOX user \"\"\r\n") {
        Ok((_, Response::ListRights(rights))) => {
            assert_eq!(
                rights,
                ListRights {
                    mailbox: Cow::Borrowed("INBOX"),
                    identifier: Cow::Borrowed("user"),
                    required: vec![],
                    optional: vec![],
                }
            )
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }

    // no required/always rights, and with optional rights
    match Response::parse(b"* LISTRIGHTS INBOX user \"\" l k x c\r\n") {
        Ok((_, Response::ListRights(rights))) => {
            assert_eq!(
                rights,
                ListRights {
                    mailbox: Cow::Borrowed("INBOX"),
                    identifier: Cow::Borrowed("user"),
                    required: vec![],
                    optional: vec![
                        AclRight::Lookup,
                        AclRight::CreateMailbox,
                        AclRight::DeleteMailbox,
                        AclRight::OldCreate,
                    ],
                }
            )
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }

    // with required/always rights, and with optional rights
    match Response::parse(b"* LISTRIGHTS INBOX user lkr x c\r\n") {
        Ok((_, Response::ListRights(rights))) => {
            assert_eq!(
                rights,
                ListRights {
                    mailbox: Cow::Borrowed("INBOX"),
                    identifier: Cow::Borrowed("user"),
                    required: vec![AclRight::Lookup, AclRight::CreateMailbox, AclRight::Read],
                    optional: vec![AclRight::DeleteMailbox, AclRight::OldCreate],
                }
            )
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }

    // with required/always rights, and no optional rights
    match Response::parse(b"* LISTRIGHTS INBOX user lkr\r\n") {
        Ok((_, Response::ListRights(rights))) => {
            assert_eq!(
                rights,
                ListRights {
                    mailbox: Cow::Borrowed("INBOX"),
                    identifier: Cow::Borrowed("user"),
                    required: vec![AclRight::Lookup, AclRight::CreateMailbox, AclRight::Read],
                    optional: vec![],
                }
            )
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }

    // with mailbox with spaces
    match Response::parse(b"* LISTRIGHTS \"My Folder\" user lkr x c\r\n") {
        Ok((_, Response::ListRights(rights))) => {
            assert_eq!(
                rights,
                ListRights {
                    mailbox: Cow::Borrowed("My Folder"),
                    identifier: Cow::Borrowed("user"),
                    required: vec![AclRight::Lookup, AclRight::CreateMailbox, AclRight::Read],
                    optional: vec![AclRight::DeleteMailbox, AclRight::OldCreate],
                }
            )
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

/// Test the MYRIGHTS response from RFC 4314/2086
#[test]
fn test_my_rights_response() {
    match Response::parse(b"* MYRIGHTS INBOX lkxca\r\n") {
        Ok((_, Response::MyRights(_))) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_my_rights_attributes() {
    // with rights
    match Response::parse(b"* MYRIGHTS INBOX lkr\r\n") {
        Ok((_, Response::MyRights(rights))) => {
            assert_eq!(
                rights,
                MyRights {
                    mailbox: Cow::Borrowed("INBOX"),
                    rights: vec![AclRight::Lookup, AclRight::CreateMailbox, AclRight::Read],
                }
            )
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }

    // with space in mailbox
    match Response::parse(b"* MYRIGHTS \"My Folder\" lkr\r\n") {
        Ok((_, Response::MyRights(rights))) => {
            assert_eq!(
                rights,
                MyRights {
                    mailbox: Cow::Borrowed("My Folder"),
                    rights: vec![AclRight::Lookup, AclRight::CreateMailbox, AclRight::Read],
                }
            )
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_number_overflow() {
    match Response::parse(b"* 2222222222222222222222222222222222222222222C\r\n") {
        Err(_) => {}
        _ => panic!("error required for integer overflow"),
    }
}

#[test]
fn test_unseen() {
    match Response::parse(b"* OK [UNSEEN 3] Message 3 is first unseen\r\n").unwrap() {
        (
            _,
            Response::Data {
                status: Status::Ok,
                outcome:
                    Outcome {
                        code: Some(ResponseCode::Unseen(3)),
                        information: Some(Cow::Borrowed("Message 3 is first unseen")),
                    },
            },
        ) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_body_text() {
    match Response::parse(b"* 2 FETCH (BODY[TEXT] {3}\r\nfoo)\r\n") {
        Ok((_, Response::Fetch(_, attrs))) => {
            let body = &attrs[0];
            assert_eq!(
                body,
                &AttributeValue::BodySection {
                    section: Some(SectionPath::Full(MessageSection::Text)),
                    index: None,
                    data: Some(Cow::Borrowed(b"foo")),
                },
                "body = {body:?}"
            );
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_body_structure() {
    const RESPONSE: &[u8] = b"* 15 FETCH (BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"iso-8859-1\") NIL NIL \"QUOTED-PRINTABLE\" 1315 42 NIL NIL NIL NIL))\r\n";
    match Response::parse(RESPONSE) {
        Ok((_, Response::Fetch(_, attrs))) => {
            let body = &attrs[0];
            assert!(
                matches!(*body, AttributeValue::BodyStructure(_)),
                "body = {body:?}"
            );
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

// Coverage for the lossy-decode (Cow::Owned) branch of resp_text:
// a server greeting with non-UTF-8 bytes in the message text (here
// Latin-1 "Willkommen" with ü = 0xFC) must parse without failing,
// and the information field must come back as an owned Cow with
// the U+FFFD replacement character.
#[test]
fn test_resp_text_lossy_decode_8bit() {
    let mut response: Vec<u8> = Vec::new();
    response.extend_from_slice(b"* OK Willk");
    response.push(0xFC); // Latin-1 'ü', not valid UTF-8
    response.extend_from_slice(b"ommen\r\n");

    match Response::parse(&response) {
        Ok((
            _,
            Response::Data {
                status: Status::Ok,
                outcome:
                    Outcome {
                        code: None,
                        information: Some(info),
                    },
            },
        )) => {
            assert!(
                matches!(info, Cow::Owned(_)),
                "expected lossy Owned, got {info:?}"
            );
            assert_eq!(info, "Willk\u{FFFD}ommen");
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

// Regression: BODYSTRUCTURE with an 8-bit literal in a body parameter
// (e.g. a MIME filename in Latin-1 / ISO-8859-9). Real-world IMAP
// servers (Dovecot, Cyrus) emit these for mails from clients with
// non-UTF-8 locales (Turkish "Görüntü1" is a common case from Outlook
// for Turkish). The parser must accept the bytes via lossy UTF-8
// decoding instead of failing the entire response.
#[test]
fn test_body_structure_with_8bit_literal_filename() {
    // ("name" {8}\r\n<G>\xf6<r>\xfc<n><t>\xfc<1>) — "Görüntü1" in Latin-1
    let mut response: Vec<u8> = Vec::new();
    response.extend_from_slice(b"* 15 FETCH (BODYSTRUCTURE (\"image\" \"png\" (\"name\" {8}\r\n");
    response.extend_from_slice(&[0x47, 0xF6, 0x72, 0xFC, 0x6E, 0x74, 0xFC, 0x31]);
    response
        .extend_from_slice(b") \"<part1@example.com>\" NIL \"base64\" 15440 NIL NIL NIL NIL))\r\n");
    match Response::parse(&response) {
        Ok((_, Response::Fetch(_, attrs))) => {
            assert!(
                matches!(attrs[0], AttributeValue::BodyStructure(_)),
                "body = {:?}",
                attrs[0]
            );
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_status() {
    match Response::parse(b"* STATUS blurdybloop (MESSAGES 231 UIDNEXT 44292)\r\n") {
        Ok((_, Response::MailboxData(MailboxDatum::Status { mailbox, status }))) => {
            assert_eq!(mailbox, "blurdybloop");
            assert_eq!(
                status,
                [
                    StatusAttribute::Messages(231),
                    StatusAttribute::UidNext(44292),
                ]
            );
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }

    // Outlook server sends a STATUS response with a space in the end.
    match Response::parse(b"* STATUS Sent (UIDNEXT 107) \r\n") {
        Ok((_, Response::MailboxData(MailboxDatum::Status { mailbox, status }))) => {
            assert_eq!(mailbox, "Sent");
            assert_eq!(status, [StatusAttribute::UidNext(107),]);
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }

    // mail.163.com sends a STATUS response with an empty list when asked for (UIDNEXT)
    match Response::parse(b"* STATUS \"INBOX\" ()\r\n") {
        Ok((_, Response::MailboxData(MailboxDatum::Status { mailbox, status }))) => {
            assert_eq!(mailbox, "INBOX");
            assert_eq!(status, []);
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_status_into_owned() {
    let owned: Response<'static> = {
        let input = b"* STATUS blurdybloop (HIGHESTMODSEQ 7011231777 MESSAGES 231 \
            RECENT 1 UIDNEXT 44292 UIDVALIDITY 1 UNSEEN 3 DELETED 2 SIZE 5000000000 \
            MAILBOXID (F2212ea87-6097-4256-9d51-71338625) X-UNKNOWN (a \"b c\"))\r\n"
            .to_vec();
        let (remaining, parsed) = Response::parse(&input).unwrap();
        assert!(remaining.is_empty());
        parsed.into_owned()
    };
    assert_eq!(
        owned,
        Response::MailboxData(MailboxDatum::Status {
            mailbox: Cow::Borrowed("blurdybloop"),
            status: vec![
                StatusAttribute::HighestModSeq(7_011_231_777),
                StatusAttribute::Messages(231),
                StatusAttribute::Recent(1),
                StatusAttribute::UidNext(44292),
                StatusAttribute::UidValidity(1),
                StatusAttribute::Unseen(3),
                StatusAttribute::Deleted(2),
                StatusAttribute::Size(5_000_000_000),
                StatusAttribute::MailboxId(Cow::Borrowed("F2212ea87-6097-4256-9d51-71338625")),
                StatusAttribute::Unknown {
                    name: Cow::Borrowed("X-UNKNOWN"),
                    value: Cow::Borrowed("(a \"b c\")"),
                },
            ],
        })
    );
}

#[test]
fn test_status_rfc9051_deleted_size() {
    // RFC 9051 adds DELETED (number) and SIZE (number64) to the base
    // grammar; SIZE must accept values above u32::MAX.
    match Response::parse(b"* STATUS INBOX (MESSAGES 52 DELETED 3 SIZE 5000000000)\r\n") {
        Ok((_, Response::MailboxData(MailboxDatum::Status { mailbox, status }))) => {
            assert_eq!(mailbox, "INBOX");
            assert_eq!(
                status,
                [
                    StatusAttribute::Messages(52),
                    StatusAttribute::Deleted(3),
                    StatusAttribute::Size(5_000_000_000),
                ]
            );
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_status_rfc8474_mailbox_id() {
    for (input, mbox, id) in [
        // Examples from RFC 8474 §4.3
        (
            &b"* STATUS foo (MAILBOXID (F2212ea87-6097-4256-9d51-71338625))\r\n"[..],
            "foo",
            "F2212ea87-6097-4256-9d51-71338625",
        ),
        (
            b"* STATUS INBOX (MAILBOXID (Ff8e3ead4-9389-4aff-adb1-d8d89efd8cbf))\r\n",
            "INBOX",
            "Ff8e3ead4-9389-4aff-adb1-d8d89efd8cbf",
        ),
        // a capture from imap.mail.yahoo.com
        // `mailbox` normalizes casing of INBOX
        (b"* STATUS \"Inbox\" (MAILBOXID (1))\r\n", "INBOX", "1"),
    ] {
        match Response::parse(input) {
            Ok((rest, Response::MailboxData(MailboxDatum::Status { mailbox, status }))) => {
                assert!(rest.is_empty());
                assert_eq!(mailbox, mbox);
                assert_eq!(status, [StatusAttribute::MailboxId(Cow::Borrowed(id))]);
            }
            rsp => panic!("unexpected response {rsp:?}"),
        }
    }
}

#[test]
fn test_status_rfc8474_mailbox_id_with_other_attributes() {
    match Response::parse(
        // `mailboxid` is lowercase: attribute names are case-insensitive.
        b"* STATUS INBOX (MESSAGES 231 mailboxid (Abc_123-x) UIDNEXT 44292 UIDVALIDITY 1)\r\n",
    ) {
        Ok((_, Response::MailboxData(MailboxDatum::Status { mailbox, status }))) => {
            assert_eq!(mailbox, "INBOX");
            assert_eq!(
                status,
                [
                    StatusAttribute::Messages(231),
                    // `Abc_123-x` comes back unchanged: ObjectIDs are case-sensitive.
                    StatusAttribute::MailboxId(Cow::Borrowed("Abc_123-x")),
                    StatusAttribute::UidNext(44292),
                    StatusAttribute::UidValidity(1),
                ]
            );
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_status_unknown_attribute() {
    use StatusAttribute::*;
    fn unknown<'a>(name: &'a str, value: &'a str) -> StatusAttribute<'a> {
        Unknown {
            name: Cow::Borrowed(name),
            value: Cow::Borrowed(value),
        }
    }
    for (input, expected) in [
        // Scalar values: a number, and RFC 7889's APPENDLIMIT NIL, which is not
        // a tagged-ext-simple.
        (
            &b"* STATUS INBOX (APPENDLIMIT 1048576 MESSAGES 3)\r\n"[..],
            vec![unknown("APPENDLIMIT", "1048576"), Messages(3)],
        ),
        (
            b"* STATUS INBOX (APPENDLIMIT NIL UIDNEXT 7)\r\n",
            vec![unknown("APPENDLIMIT", "NIL"), UidNext(7)],
        ),
        // A sequence-set, which is a tagged-ext-simple but not an astring.
        (
            b"* STATUS INBOX (X-SEQ 1:*,5 UNSEEN 2)\r\n",
            vec![unknown("X-SEQ", "1:*,5"), Unseen(2)],
        ),
        // A quoted string containing a space and a parenthesis.
        (
            b"* STATUS INBOX (X-STR \"a b)\" RECENT 1)\r\n",
            vec![unknown("X-STR", "\"a b)\""), Recent(1)],
        ),
        // A parenthesized value, and an empty one.
        (
            b"* STATUS INBOX (X-LIST (a b) X-EMPTY () UIDVALIDITY 9)\r\n",
            vec![
                unknown("X-LIST", "(a b)"),
                unknown("X-EMPTY", "()"),
                UidValidity(9),
            ],
        ),
        // A nested tagged-ext-comp containing a quoted string and a literal.
        (
            b"* STATUS INBOX (X-NEST (a (b \"c d\") ((e) {3}\r\nf)g)) SIZE 10)\r\n",
            vec![
                unknown("X-NEST", "(a (b \"c d\") ((e) {3}\r\nf)g))"),
                Size(10),
            ],
        ),
        // Invalid UTF-8 in a literal is replaced rather than failing.
        (
            b"* STATUS INBOX (X-BIN {1}\r\n\xff)\r\n",
            vec![unknown("X-BIN", "{1}\r\n\u{FFFD}")],
        ),
        // A malformed MAILBOXID falls back to Unknown rather than failing.
        (
            b"* STATUS INBOX (mailboxid NIL MESSAGES 4)\r\n",
            vec![unknown("mailboxid", "NIL"), Messages(4)],
        ),
    ] {
        match Response::parse(input) {
            Ok((rest, Response::MailboxData(MailboxDatum::Status { mailbox, status }))) => {
                assert!(rest.is_empty());
                assert_eq!(mailbox, "INBOX");
                assert_eq!(status, expected);
            }
            rsp => panic!("unexpected response {rsp:?}"),
        }
    }
}

#[test]
fn test_status_unknown_attribute_nesting_limit() {
    let nested = |depth: usize| {
        format!(
            "* STATUS INBOX (X-NEST {}a{} MESSAGES 1)\r\n",
            "(".repeat(depth),
            ")".repeat(depth)
        )
    };
    match Response::parse(nested(7).as_bytes()) {
        Ok((_, Response::MailboxData(MailboxDatum::Status { status, .. }))) => {
            assert_eq!(
                status,
                [
                    StatusAttribute::Unknown {
                        name: Cow::Borrowed("X-NEST"),
                        value: Cow::Borrowed("(((((((a)))))))"),
                    },
                    StatusAttribute::Messages(1)
                ]
            );
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
    assert!(matches!(
        Response::parse(nested(8).as_bytes()),
        Err(nom::Err::Failure(_))
    ));
    assert!(matches!(
        Response::parse(nested(100_000).as_bytes()),
        Err(nom::Err::Failure(_))
    ));
}

#[test]
fn test_notify() {
    match Response::parse(b"* 3501 EXPUNGE\r\n") {
        Ok((_, Response::Expunge(3501))) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }
    match Response::parse(b"* 3501 EXISTS\r\n") {
        Ok((_, Response::MailboxData(MailboxDatum::Exists(3501)))) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }
    match Response::parse(b"+ idling\r\n") {
        Ok((
            _,
            Response::Continue(Outcome {
                code: None,
                information: Some(Cow::Borrowed("idling")),
            }),
        )) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_search() {
    // also allow trailing whitespace in SEARCH responses
    for empty_response in &["* SEARCH\r\n", "* SEARCH \r\n"] {
        match Response::parse(empty_response.as_bytes()) {
            Ok((_, Response::MailboxData(MailboxDatum::Search(ids)))) => {
                assert!(ids.is_empty());
            }
            rsp => panic!("unexpected response {rsp:?}"),
        }
    }
    for response in &["* SEARCH 12345 67890\r\n", "* SEARCH 12345 67890 \r\n"] {
        match Response::parse(response.as_bytes()) {
            Ok((_, Response::MailboxData(MailboxDatum::Search(ids)))) => {
                assert_eq!(ids[0], 12345);
                assert_eq!(ids[1], 67890);
            }
            rsp => panic!("unexpected response {rsp:?}"),
        }
    }
}

#[test]
fn test_sort() {
    // also allow trailing whitespace in SEARCH responses
    for empty_response in &["* SORT\r\n", "* SORT \r\n"] {
        match Response::parse(empty_response.as_bytes()) {
            Ok((_, Response::MailboxData(MailboxDatum::Sort(ids)))) => {
                assert!(ids.is_empty());
            }
            rsp => panic!("unexpected response {rsp:?}"),
        }
    }
    for response in &["* SORT 12345 67890\r\n", "* SORT 12345 67890 \r\n"] {
        match Response::parse(response.as_bytes()) {
            Ok((_, Response::MailboxData(MailboxDatum::Sort(ids)))) => {
                assert_eq!(ids[0], 12345);
                assert_eq!(ids[1], 67890);
            }
            rsp => panic!("unexpected response {rsp:?}"),
        }
    }
}

#[test]
fn test_uid_fetch() {
    match Response::parse(b"* 4 FETCH (UID 71372 RFC822.HEADER {10275}\r\n") {
        Err(nom::Err::Incomplete(nom::Needed::Size(size))) => {
            assert_eq!(size, NonZeroUsize::new(10275).unwrap());
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_uid_fetch_extra_space() {
    // DavMail inserts an extra space after RFC822.HEADER
    match Response::parse(b"* 4 FETCH (UID 71372 RFC822.HEADER  {10275}\r\n") {
        Err(nom::Err::Incomplete(nom::Needed::Size(size))) => {
            assert_eq!(size, NonZeroUsize::new(10275).unwrap());
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_header_fields() {
    const RESPONSE: &[u8] = b"* 1 FETCH (UID 1 BODY[HEADER.FIELDS (CHAT-VERSION)] {21}\r\nChat-Version: 1.0\r\n\r\n)\r\n";

    match Response::parse(RESPONSE) {
        Ok((_, Response::Fetch(_, _))) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_envelope_subject_with_escapes() {
    match Response::parse(
        b"* 1 FETCH (ENVELOPE (NIL \"Say \\\"Hi\\\" \\\\ Bye\" NIL NIL NIL NIL NIL NIL NIL NIL))\r\n",
    ) {
        Ok((_, Response::Fetch(1, attrs))) => match &attrs[0] {
            AttributeValue::Envelope(envelope) => {
                assert_eq!(envelope.subject.as_deref(), Some(&b"Say \"Hi\" \\ Bye"[..]));
            }
            other => panic!("expected Envelope, got {other:?}"),
        },
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_envelope_subject_without_escapes() {
    match Response::parse(b"* 1 FETCH (ENVELOPE (NIL \"Hi\" NIL NIL NIL NIL NIL NIL NIL NIL))\r\n")
    {
        Ok((_, Response::Fetch(1, attrs))) => match &attrs[0] {
            AttributeValue::Envelope(envelope) => assert!(
                matches!(envelope.subject, Some(Cow::Borrowed(b"Hi"))),
                "subject = {:?}",
                envelope.subject
            ),
            other => panic!("expected Envelope, got {other:?}"),
        },
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_response_codes() {
    match Response::parse(b"* OK [ALERT] Alert!\r\n") {
        Ok((
            _,
            Response::Data {
                status: Status::Ok,
                outcome:
                    Outcome {
                        code: Some(ResponseCode::Alert),
                        information: Some(Cow::Borrowed("Alert!")),
                    },
            },
        )) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }

    match Response::parse(b"* NO [PARSE] Something\r\n") {
        Ok((
            _,
            Response::Data {
                status: Status::No,
                outcome:
                    Outcome {
                        code: Some(ResponseCode::Parse),
                        information: Some(Cow::Borrowed("Something")),
                    },
            },
        )) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }

    match Response::parse(b"* OK [CAPABILITY IMAP4rev1 IDLE] Logged in\r\n") {
        Ok((
            _,
            Response::Data {
                status: Status::Ok,
                outcome:
                    Outcome {
                        code: Some(ResponseCode::Capabilities(c)),
                        information: Some(Cow::Borrowed("Logged in")),
                    },
            },
        )) => {
            assert_eq!(c.len(), 2);
            assert_eq!(c[0], Capability::Imap4rev1);
            assert_eq!(c[1], Capability::Atom(Cow::Borrowed("IDLE")));
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }

    match Response::parse(b"* OK [CAPABILITY UIDPLUS IMAP4rev1 IDLE] Logged in\r\n") {
        Ok((
            _,
            Response::Data {
                status: Status::Ok,
                outcome:
                    Outcome {
                        code: Some(ResponseCode::Capabilities(c)),
                        information: Some(Cow::Borrowed("Logged in")),
                    },
            },
        )) => {
            assert_eq!(c.len(), 3);
            assert_eq!(c[0], Capability::Atom(Cow::Borrowed("UIDPLUS")));
            assert_eq!(c[1], Capability::Imap4rev1);
            assert_eq!(c[2], Capability::Atom(Cow::Borrowed("IDLE")));
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }

    // Missing IMAP4rev1
    match Response::parse(b"* OK [CAPABILITY UIDPLUS IDLE] Logged in\r\n") {
        Ok((
            _,
            Response::Data {
                status: Status::Ok,
                outcome:
                    Outcome {
                        code: None,
                        information: Some(Cow::Borrowed("[CAPABILITY UIDPLUS IDLE] Logged in")),
                    },
            },
        )) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }

    // "Logged in" response with UTF-8-encoded en dash (U+2013 codepoint) in it.
    // This was returned by mail.systemausfall.org on 2026-09-14.
    match Response::parse(b"* OK [CAPABILITY IMAP4rev1 LOGIN-REFERRALS ID ENABLE IDLE SASL-IR LITERAL+ AUTH=PLAIN AUTH=LOGIN AUTH=XOAUTH2] Logged in \xe2\x80\x93 go ahead!\r\n") {
        Ok((
            _,
            Response::Data {
                status: Status::Ok,
                outcome:
                    Outcome {
                        code: Some(ResponseCode::Capabilities(_)),
                        information:
                            Some(Cow::Borrowed(
                                "Logged in \u{2013} go ahead!",
                            )),
                    },
            },
        )) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }

    match Response::parse(b"* NO [BADCHARSET] error\r\n") {
        Ok((
            _,
            Response::Data {
                status: Status::No,
                outcome:
                    Outcome {
                        code: Some(ResponseCode::BadCharset(None)),
                        information: Some(Cow::Borrowed("error")),
                    },
            },
        )) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }

    match Response::parse(b"* NO [BADCHARSET (utf-8 latin1)] error\r\n") {
        Ok((
            _,
            Response::Data {
                status: Status::No,
                outcome:
                    Outcome {
                        code: Some(ResponseCode::BadCharset(Some(v))),
                        information: Some(Cow::Borrowed("error")),
                    },
            },
        )) => {
            assert_eq!(v.len(), 2);
            assert_eq!(v[0], "utf-8");
            assert_eq!(v[1], "latin1");
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }

    match Response::parse(b"* NO [BADCHARSET ()] error\r\n") {
        Ok((
            _,
            Response::Data {
                status: Status::No,
                outcome:
                    Outcome {
                        code: None,
                        information: Some(Cow::Borrowed("[BADCHARSET ()] error")),
                    },
            },
        )) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }

    match Response::parse(b"* OK [ALERT]\xc3\xa9\r\n") {
        Ok((
            _,
            Response::Data {
                status: Status::Ok,
                outcome:
                    Outcome {
                        code: Some(ResponseCode::Alert),
                        information: Some(Cow::Borrowed("é")),
                    },
            },
        )) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_incomplete_fetch() {
    match Response::parse(b"* 4644 FETCH (UID ") {
        Err(nom::Err::Incomplete(_)) => {}
        rsp => panic!("should be incomplete: {rsp:?}"),
    }
}

#[test]
fn test_fetch_response_whitespace_tolerance() {
    // Allow extra whitespace before the closing parenthesis.
    let input = b"* 11784 FETCH (UID 87567 INTERNALDATE \"06-May-2023 18:48:30 +0200\" RFC822.SIZE 5799845 )\r\n";
    assert!(Response::parse(input).is_ok());
}

#[test]
fn test_continuation() {
    // regular RFC compliant
    match Response::parse(b"+ \r\n") {
        Ok((
            _,
            Response::Continue(Outcome {
                code: None,
                information: None,
            }),
        )) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }

    // short version, sent by yandex
    match Response::parse(b"+\r\n") {
        Ok((
            _,
            Response::Continue(Outcome {
                code: None,
                information: None,
            }),
        )) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_enabled() {
    let expected = Response::Enabled(vec![
        Capability::Atom(Cow::Borrowed("QRESYNC")),
        Capability::Atom(Cow::Borrowed("X-GOOD-IDEA")),
    ]);
    let owned = {
        let input = b"* ENABLED QRESYNC X-GOOD-IDEA\r\n".to_vec();
        let (remaining, response) = Response::parse(&input).unwrap();
        assert!(remaining.is_empty());
        assert_eq!(response, expected);
        response.into_owned()
    };
    assert_eq!(owned, expected);
}

#[test]
fn test_enabled_empty() {
    assert_eq!(
        Response::parse(b"* ENABLED\r\n"),
        Ok((&b""[..], Response::Enabled(vec![])))
    );
}

#[test]
fn test_enabled_uidonly() {
    assert_eq!(
        Response::parse(b"* ENABLED UIDONLY\r\n"),
        Ok((
            &b""[..],
            Response::Enabled(vec![Capability::Atom(Cow::Borrowed("UIDONLY"))])
        ))
    );
}

#[test]
fn test_capability_uidonly() {
    assert_eq!(
        Response::parse(b"* CAPABILITY IMAP4rev1 UIDONLY\r\n"),
        Ok((
            &b""[..],
            Response::Capabilities(vec![
                Capability::Imap4rev1,
                Capability::Atom(Cow::Borrowed("UIDONLY")),
            ])
        ))
    );
}

#[test]
fn test_uidfetch_metadata_without_redundant_uid() {
    match Response::parse(
        b"* 25996 UIDFETCH (FLAGS (\\Seen) RFC822.SIZE 321 INTERNALDATE \"01-Jan-2026 00:00:00 +0000\")\r\n",
    ) {
        Ok((_, Response::UidFetch(25996, attrs))) => {
            assert!(matches!(attrs[0], AttributeValue::Flags(_)));
            assert!(matches!(attrs[1], AttributeValue::Rfc822Size(321)));
            assert!(matches!(attrs[2], AttributeValue::InternalDate(_)));
            assert!(!attrs
                .iter()
                .any(|attr| matches!(attr, AttributeValue::Uid(_))));
        }
        rsp => panic!("Unexpected response: {rsp:?}"),
    }
}

#[test]
fn test_uidfetch_with_redundant_uid() {
    match Response::parse(b"* 25900 UIDFETCH (FLAGS () UID 25900)\r\n") {
        Ok((_, Response::UidFetch(25900, attrs))) => {
            assert!(matches!(attrs[0], AttributeValue::Flags(_)));
            assert!(matches!(attrs[1], AttributeValue::Uid(25900)));
        }
        rsp => panic!("Unexpected response: {rsp:?}"),
    }
}

#[test]
fn test_uidfetch_body_literal() {
    match Response::parse(b"* 42 UIDFETCH (UID 42 BODY[] {5}\r\nhello)\r\n") {
        Ok((_, Response::UidFetch(42, attrs))) => {
            assert!(matches!(attrs[0], AttributeValue::Uid(42)));
            assert!(matches!(
                &attrs[1],
                AttributeValue::BodySection {
                    data: Some(body),
                    ..
                } if body.as_ref() == b"hello"
            ));
        }
        rsp => panic!("Unexpected response: {rsp:?}"),
    }
}

#[test]
fn test_malformed_uidfetch() {
    assert!(Response::parse(b"* UIDFETCH (FLAGS ())\r\n").is_err());
    assert!(Response::parse(b"* 42 UIDFETCH FLAGS ()\r\n").is_err());
    assert!(matches!(
        Response::parse(b"* 42 UIDFETCH (FLAGS "),
        Err(nom::Err::Incomplete(_))
    ));
}

#[test]
fn test_uidfetch_rejects_zero_uid() {
    assert!(Response::parse(b"* 0 UIDFETCH (FLAGS ())\r\n").is_err());
}

#[test]
fn test_uidfetch_accepts_uid_boundaries() {
    for (response, expected_uid) in [
        (&b"* 1 UIDFETCH (FLAGS ())\r\n"[..], 1),
        (&b"* 4294967295 UIDFETCH (FLAGS ())\r\n"[..], u32::MAX),
    ] {
        match Response::parse(response) {
            Ok((_, Response::UidFetch(uid, _))) => assert_eq!(uid, expected_uid),
            rsp => panic!("Unexpected response: {rsp:?}"),
        }
    }
}

#[test]
fn test_uidonly_and_message_limit_response_codes() {
    match Response::parse(b"A1 BAD [UIDREQUIRED] use UIDs\r\n") {
        Ok((
            _,
            Response::Done {
                outcome:
                    Outcome {
                        code: Some(ResponseCode::UidRequired),
                        ..
                    },
                ..
            },
        )) => {}
        rsp => panic!("Unexpected response: {rsp:?}"),
    }

    match Response::parse(b"A2 OK [MESSAGELIMIT 1000 23221] partial\r\n") {
        Ok((
            _,
            Response::Done {
                outcome:
                    Outcome {
                        code:
                            Some(ResponseCode::MessageLimit {
                                limit: 1000,
                                last_uid: Some(23221),
                            }),
                        ..
                    },
                ..
            },
        )) => {}
        rsp => panic!("Unexpected response: {rsp:?}"),
    }

    match Response::parse(b"A3 NO [MESSAGELIMIT 1000] too many\r\n") {
        Ok((
            _,
            Response::Done {
                outcome:
                    Outcome {
                        code:
                            Some(ResponseCode::MessageLimit {
                                limit: 1000,
                                last_uid: None,
                            }),
                        ..
                    },
                ..
            },
        )) => {}
        rsp => panic!("Unexpected response: {rsp:?}"),
    }
}

#[test]
fn test_untagged_message_limit_response_code() {
    match Response::parse(b"* NO [MESSAGELIMIT 1000 23221] partial\r\n") {
        Ok((
            _,
            Response::Data {
                status: Status::No,
                outcome:
                    Outcome {
                        code: Some(ResponseCode::MessageLimit { limit, last_uid }),
                        ..
                    },
                ..
            },
        )) => {
            assert_eq!(limit, 1000);
            assert_eq!(last_uid, Some(23221));
        }
        rsp => panic!("Unexpected response: {rsp:?}"),
    }
}

#[test]
fn test_message_limit_rejects_zero_values() {
    for response in [
        &b"A1 OK [MESSAGELIMIT 0] invalid\r\n"[..],
        &b"A2 OK [MESSAGELIMIT 1000 0] invalid\r\n"[..],
    ] {
        assert!(!matches!(
            Response::parse(response),
            Ok((
                _,
                Response::Done {
                    outcome: Outcome {
                        code: Some(ResponseCode::MessageLimit { .. }),
                        ..
                    },
                    ..
                }
            ))
        ));
    }
}

#[test]
fn test_message_limit_accepts_nonzero_boundaries() {
    for (response, expected_limit, expected_last_uid) in [
        (&b"A1 OK [MESSAGELIMIT 1 1] partial\r\n"[..], 1, 1),
        (
            &b"A2 OK [MESSAGELIMIT 4294967295 4294967295] partial\r\n"[..],
            u32::MAX,
            u32::MAX,
        ),
    ] {
        match Response::parse(response) {
            Ok((
                _,
                Response::Done {
                    outcome:
                        Outcome {
                            code: Some(ResponseCode::MessageLimit { limit, last_uid }),
                            ..
                        },
                    ..
                },
            )) => {
                assert_eq!(limit, expected_limit);
                assert_eq!(last_uid, Some(expected_last_uid));
            }
            rsp => panic!("Unexpected response: {rsp:?}"),
        }
    }
}

#[test]
fn test_uidonly_responses_into_owned() {
    for response in [
        &b"* 42 UIDFETCH (UID 42 BODY[] {5}\r\nhello)\r\n"[..],
        &b"A1 BAD [UIDREQUIRED] use UIDs\r\n"[..],
        &b"A2 OK [MESSAGELIMIT 1000 23221] partial\r\n"[..],
        &b"* NO [MESSAGELIMIT 1000] too many\r\n"[..],
    ] {
        let owned: Response<'static> = {
            let input = response.to_vec();
            let (remaining, parsed) = Response::parse(&input).expect("valid response");
            assert!(remaining.is_empty());
            parsed.into_owned()
        };

        let (_, expected) = Response::parse(response).expect("valid response");
        assert_eq!(owned, expected);
    }
}

#[test]
fn test_uidfetch_streaming_and_case() {
    let response = b"* 42 uidfetch (UID 42 BODY[] {5}\r\nhello)\r\n";
    assert!(matches!(
        Response::parse(&response[..response.len() - 4]),
        Err(nom::Err::Incomplete(_))
    ));

    match Response::parse(response) {
        Ok(([], Response::UidFetch(42, attrs))) => {
            assert!(matches!(
                &attrs[1],
                AttributeValue::BodySection {
                    data: Some(body),
                    ..
                } if body.as_ref() == b"hello"
            ));
        }
        rsp => panic!("Unexpected response: {rsp:?}"),
    }
}

#[test]
fn test_uidonly_numeric_overflow() {
    assert!(Response::parse(b"* 4294967296 UIDFETCH (FLAGS ())\r\n").is_err());

    for response in [
        &b"A1 OK [MESSAGELIMIT 4294967296] invalid\r\n"[..],
        &b"A2 OK [MESSAGELIMIT 1000 4294967296] invalid\r\n"[..],
    ] {
        assert!(!matches!(
            Response::parse(response),
            Ok((
                _,
                Response::Done {
                    outcome: Outcome {
                        code: Some(ResponseCode::MessageLimit { .. }),
                        ..
                    },
                    ..
                }
            ))
        ));
    }
}

#[test]
fn test_flags() {
    // Invalid response (FLAGS can't include \*) from Zoho Mail server.
    //
    // As a workaround, such response is parsed without error.
    match Response::parse(b"* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)\r\n") {
        Ok((_, capabilities)) => assert_eq!(
            capabilities,
            Response::MailboxData(MailboxDatum::Flags(vec![
                Cow::Borrowed("\\Answered"),
                Cow::Borrowed("\\Flagged"),
                Cow::Borrowed("\\Deleted"),
                Cow::Borrowed("\\Seen"),
                Cow::Borrowed("\\Draft"),
                Cow::Borrowed("\\*")
            ]))
        ),
        rsp => panic!("Unexpected response: {rsp:?}"),
    }

    // Invalid response (FLAGS can't include ']') from some unknown providers.
    //
    // As a workaround, such response is parsed without error.
    match Response::parse(b"* FLAGS (OIB-Seen-[Gmail]/All)\r\n") {
        Ok((_, capabilities)) => assert_eq!(
            capabilities,
            Response::MailboxData(MailboxDatum::Flags(vec![Cow::Borrowed(
                "OIB-Seen-[Gmail]/All"
            )]))
        ),
        rsp => panic!("Unexpected response: {rsp:?}"),
    }
}

#[test]
fn test_vanished() {
    match Response::parse(b"* VANISHED (EARLIER) 1,2,3:8\r\n") {
        Ok((_, Response::Vanished { earlier, uids })) => {
            assert!(earlier);
            assert_eq!(uids.len(), 3);
            let v = &uids[0];
            assert_eq!(*v.start(), 1);
            assert_eq!(*v.end(), 1);
            let v = &uids[1];
            assert_eq!(*v.start(), 2);
            assert_eq!(*v.end(), 2);
            let v = &uids[2];
            assert_eq!(*v.start(), 3);
            assert_eq!(*v.end(), 8);
        }
        rsp => panic!("Unexpected response: {rsp:?}"),
    }

    match Response::parse(b"* VANISHED 1,2,3:8,10\r\n") {
        Ok((_, Response::Vanished { earlier, uids })) => {
            assert!(!earlier);
            assert_eq!(uids.len(), 4);
        }
        rsp => panic!("Unexpected response: {rsp:?}"),
    }

    match Response::parse(b"* VANISHED (EARLIER) 1\r\n") {
        Ok((_, Response::Vanished { earlier, uids })) => {
            assert!(earlier);
            assert_eq!(uids.len(), 1);
            assert_eq!(uids[0].clone().collect::<Vec<u32>>(), vec![1]);
        }
        rsp => panic!("Unexpected response: {rsp:?}"),
    }

    match Response::parse(b"* VANISHED 1\r\n") {
        Ok((_, Response::Vanished { earlier, uids })) => {
            assert!(!earlier);
            assert_eq!(uids.len(), 1);
        }
        rsp => panic!("Unexpected response: {rsp:?}"),
    }

    assert!(Response::parse(b"* VANISHED \r\n").is_err());
    assert!(Response::parse(b"* VANISHED (EARLIER) \r\n").is_err());
}

#[test]
fn test_uidplus() {
    match dbg!(Response::parse(
        b"* OK [APPENDUID 38505 3955] APPEND completed\r\n"
    )) {
        Ok((
            _,
            Response::Data {
                status: Status::Ok,
                outcome:
                    Outcome {
                        code: Some(ResponseCode::AppendUid(38505, uid_set)),
                        information: Some(Cow::Borrowed("APPEND completed")),
                    },
            },
        )) if uid_set == [3955.into()] => {}
        rsp => panic!("Unexpected response: {rsp:?}"),
    }
    match dbg!(Response::parse(
        b"* OK [COPYUID 38505 304,319:320 3956:3958] Done\r\n"
    )) {
        Ok((
            _,
            Response::Data {
                status: Status::Ok,
                outcome:
                    Outcome {
                        code: Some(ResponseCode::CopyUid(38505, uid_set_src, uid_set_dst)),
                        information: Some(Cow::Borrowed("Done")),
                    },
            },
        )) if uid_set_src == [304.into(), (319..=320).into()]
            && uid_set_dst == [(3956..=3958).into()] => {}
        rsp => panic!("Unexpected response: {rsp:?}"),
    }
    match dbg!(Response::parse(
        b"* NO [UIDNOTSTICKY] Non-persistent UIDs\r\n"
    )) {
        Ok((
            _,
            Response::Data {
                status: Status::No,
                outcome:
                    Outcome {
                        code: Some(ResponseCode::UidNotSticky),
                        information: Some(Cow::Borrowed("Non-persistent UIDs")),
                    },
            },
        )) => {}
        rsp => panic!("Unexpected response: {rsp:?}"),
    }
}

#[test]
fn test_imap_body_structure() {
    let test = b"\
    * 1569 FETCH (\
        BODYSTRUCTURE (\
            (\
                (\
                    (\
                        \"TEXT\" \"PLAIN\" \
                        (\"CHARSET\" \"ISO-8859-1\") NIL NIL \
                        \"QUOTED-PRINTABLE\" 833 30 NIL NIL NIL\
                    )\
                    (\
                        \"TEXT\" \"HTML\" \
                        (\"CHARSET\" \"ISO-8859-1\") NIL NIL \
                        \"QUOTED-PRINTABLE\" 3412 62 NIL \
                        (\"INLINE\" NIL) NIL\
                    ) \
                    \"ALTERNATIVE\" (\"BOUNDARY\" \"2__=fgrths\") NIL NIL\
                )\
                (\
                    \"IMAGE\" \"GIF\" \
                    (\"NAME\" \"485039.gif\") \"<2__=lgkfjr>\" NIL \
                    \"BASE64\" 64 NIL (\"INLINE\" (\"FILENAME\" \"485039.gif\")) \
                    NIL\
                ) \
                \"RELATED\" (\"BOUNDARY\" \"1__=fgrths\") NIL NIL\
            )\
            (\
                \"APPLICATION\" \"PDF\" \
                (\"NAME\" \"title.pdf\") \
                \"<1__=lgkfjr>\" NIL \"BASE64\" 333980 NIL \
                (\"ATTACHMENT\" (\"FILENAME\" \"title.pdf\")) NIL\
            ) \
            \"MIXED\" (\"BOUNDARY\" \"0__=fgrths\") NIL NIL\
        )\
    )\r\n";

    let (_, resp) = Response::parse(test).unwrap();
    match resp {
        Response::Fetch(_, f) => {
            let bodystructure = f
                .iter()
                .flat_map(|f| match f {
                    AttributeValue::BodyStructure(e) => Some(e),
                    _ => None,
                })
                .next()
                .unwrap();

            let parser = BodyStructParser::new(bodystructure);

            let element = parser.search(|b: &BodyStructure| {
                matches!(b, BodyStructure::Basic { ref common, .. } if common.ty.ty == "APPLICATION")
            });

            assert_eq!(element, Some(vec![2]));
        }
        _ => panic!("invalid FETCH command test"),
    };
}

#[test]
fn test_body_struct_parser_part_numbers() {
    let input = br#"(("TEXT" "PLAIN" NIL NIL NIL "7BIT" 1 1)(("TEXT" "HTML" NIL NIL NIL "7BIT" 1 1)("IMAGE" "PNG" NIL NIL NIL "BASE64" 1)("IMAGE" "GIF" NIL NIL NIL "BASE64" 1) "RELATED")("APPLICATION" "PDF" NIL NIL NIL "BASE64" 1)("AUDIO" "MPEG" NIL NIL NIL "BASE64" 1) "MIXED")"#;
    let (_, body) = BodyStructure::parse(input, BodyStructure::MAX_DEPTH).unwrap();
    let parser = BodyStructParser::new(&body);

    for (subtype, path) in [
        ("MIXED", vec![]),
        ("PLAIN", vec![1]),
        ("RELATED", vec![2]),
        ("HTML", vec![2, 1]),
        ("PNG", vec![2, 2]),
        ("GIF", vec![2, 3]),
        ("PDF", vec![3]),
        ("MPEG", vec![4]),
    ] {
        let found = parser.search(|body| {
            let (BodyStructure::Basic { common, .. }
            | BodyStructure::Text { common, .. }
            | BodyStructure::Message { common, .. }
            | BodyStructure::Multipart { common, .. }) = body;
            common.ty.subtype == subtype
        });
        assert_eq!(found, Some(path), "{subtype}");
    }
}

#[test]
fn test_parsing_of_quota_capability_in_login_response() {
    match Response::parse(b"* OK [CAPABILITY IMAP4rev1 IDLE QUOTA] Logged in\r\n") {
        Ok((
            _,
            Response::Data {
                status: Status::Ok,
                outcome:
                    Outcome {
                        code: Some(ResponseCode::Capabilities(c)),
                        information: Some(Cow::Borrowed("Logged in")),
                    },
            },
        )) => {
            assert_eq!(c.len(), 3);
            assert_eq!(c[0], Capability::Imap4rev1);
            assert_eq!(c[1], Capability::Atom(Cow::Borrowed("IDLE")));
            assert_eq!(c[2], Capability::Atom(Cow::Borrowed("QUOTA")));
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_parsing_of_bye_response() {
    match Response::parse(b"* BYE\r\n") {
        Ok((
            _,
            Response::Data {
                status: Status::Bye,
                outcome:
                    Outcome {
                        code: None,
                        information: None,
                    },
            },
        )) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    };
    match Response::parse(b"* BYE Autologout; idle for too long\r\n") {
        Ok((
            _,
            Response::Data {
                status: Status::Bye,
                outcome:
                    Outcome {
                        code: None,
                        information: Some(Cow::Borrowed("Autologout; idle for too long")),
                    },
            },
        )) => {}
        rsp => panic!("unexpected response {rsp:?}"),
    };
}

// ── RFC 8474 OBJECTID (EMAILID / THREADID) — Apache James 3.9 ───────────────

#[test]
fn test_fetch_rfc8474_emailid() {
    // James sends EMAILID in FETCH responses when the client requests it.
    match Response::parse(
        b"* 1 FETCH (UID 123 EMAILID (M6d952b5c6f82bfd8) BODY[]<0> {5}\r\nhello)\r\n",
    ) {
        Ok((_, Response::Fetch(1, attrs))) => {
            assert_eq!(attrs.len(), 3);
            assert!(matches!(attrs[0], AttributeValue::Uid(123)));
            match &attrs[1] {
                AttributeValue::EmailId(id) => assert_eq!(id.as_ref(), "M6d952b5c6f82bfd8"),
                other => panic!("expected EmailId, got {other:?}"),
            }
            assert!(matches!(
                attrs[2],
                AttributeValue::BodySection { index: Some(0), .. }
            ));
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_fetch_rfc8474_threadid() {
    match Response::parse(
        b"* 1 FETCH (UID 123 THREADID (T64b4c7e452f961e2) BODY[]<0> {5}\r\nhello)\r\n",
    ) {
        Ok((_, Response::Fetch(1, attrs))) => {
            assert_eq!(attrs.len(), 3);
            match &attrs[1] {
                AttributeValue::ThreadId(Some(id)) => {
                    assert_eq!(id.as_ref(), "T64b4c7e452f961e2");
                }
                other => panic!("expected ThreadId(Some), got {other:?}"),
            }
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_fetch_rfc8474_threadid_nil() {
    // RFC 8474 §5.2: THREADID can be NIL for messages with no thread association.
    match Response::parse(b"* 1 FETCH (UID 7 THREADID NIL BODY[]<0> {2}\r\nhi)\r\n") {
        Ok((_, Response::Fetch(1, attrs))) => {
            assert_eq!(attrs.len(), 3);
            assert!(matches!(attrs[1], AttributeValue::ThreadId(None)));
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_fetch_rfc8474_emailid_and_threadid() {
    // Both attributes in the same FETCH response.
    match Response::parse(
        b"* 1 FETCH (UID 42 EMAILID (Mdeadbeef) THREADID (Tcafebabe) BODY[]<0> {3}\r\nhey)\r\n",
    ) {
        Ok((_, Response::Fetch(1, attrs))) => {
            assert_eq!(attrs.len(), 4);
            assert!(matches!(attrs[0], AttributeValue::Uid(42)));
            match &attrs[1] {
                AttributeValue::EmailId(id) => assert_eq!(id.as_ref(), "Mdeadbeef"),
                other => panic!("expected EmailId, got {other:?}"),
            }
            match &attrs[2] {
                AttributeValue::ThreadId(Some(id)) => assert_eq!(id.as_ref(), "Tcafebabe"),
                other => panic!("expected ThreadId(Some), got {other:?}"),
            }
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_fetch_unknown_savedate_fallback() {
    // RFC 8514 §2: SAVEDATE is not yet typed first-class.  Confirm the
    // catch-all `msg_att_unknown` still absorbs unknown extension
    // attributes so that the rest of the FETCH list keeps parsing.
    match Response::parse(
        b"* 1 FETCH (UID 9 SAVEDATE \"01-Jan-2025 12:00:00 +0000\" BODY[]<0> {2}\r\nok)\r\n",
    ) {
        Ok((_, Response::Fetch(1, attrs))) => {
            assert_eq!(attrs.len(), 3);
            assert!(matches!(attrs[0], AttributeValue::Uid(9)));
            assert!(matches!(attrs[1], AttributeValue::Unknown));
            assert!(matches!(
                attrs[2],
                AttributeValue::BodySection { index: Some(0), .. }
            ));
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

// ── RFC 8970 PREVIEW — Dovecot 2.4 ───────────────────────────────────────────

#[test]
fn test_fetch_rfc8970_preview() {
    match Response::parse(
        b"* 1 FETCH (UID 1 FLAGS () PREVIEW \"Hello Bob, the meeting moved to Thursday.\" RFC822.SIZE 162)\r\n",
    ) {
        Ok((_, Response::Fetch(1, attrs))) => {
            assert_eq!(attrs.len(), 4);
            match &attrs[2] {
                AttributeValue::Preview(Some(preview)) => {
                    assert_eq!(preview.as_ref(), "Hello Bob, the meeting moved to Thursday.");
                }
                other => panic!("expected Preview(Some), got {other:?}"),
            }
            assert!(matches!(attrs[3], AttributeValue::Rfc822Size(162)));
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_fetch_rfc8970_preview_quoted_specials() {
    // The preview is message text, so it can hold quotes, backslashes and
    // parentheses that must not end the attribute list.
    match Response::parse(
        b"* 2 FETCH (UID 2 PREVIEW \"She said \\\"ship it\\\" (today) and left C:\\\\temp alone.\")\r\n",
    ) {
        Ok((_, Response::Fetch(2, attrs))) => {
            assert_eq!(attrs.len(), 2);
            match &attrs[1] {
                AttributeValue::Preview(Some(preview)) => assert_eq!(
                    preview.as_ref(),
                    "She said \"ship it\" (today) and left C:\\temp alone."
                ),
                other => panic!("expected Preview(Some), got {other:?}"),
            }
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_fetch_rfc8970_preview_literal() {
    // Dovecot sends a preview holding non-ASCII text as a literal.
    match Response::parse(
        "* 3 FETCH (UID 3 PREVIEW {45}\r\nCafé déjà vu — 日本語のテキスト.)\r\n".as_bytes(),
    ) {
        Ok((_, Response::Fetch(3, attrs))) => {
            assert_eq!(attrs.len(), 2);
            match &attrs[1] {
                AttributeValue::Preview(Some(preview)) => {
                    assert_eq!(preview.as_ref(), "Café déjà vu — 日本語のテキスト.");
                }
                other => panic!("expected Preview(Some), got {other:?}"),
            }
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_fetch_rfc8970_preview_empty() {
    // RFC 8970 §3.2: a message with no previewable text has a zero-length
    // preview, which is distinct from NIL.
    match Response::parse(b"* 7 FETCH (UID 7 PREVIEW \"\")\r\n") {
        Ok((_, Response::Fetch(7, attrs))) => {
            assert_eq!(attrs.len(), 2);
            match &attrs[1] {
                AttributeValue::Preview(Some(preview)) => assert_eq!(preview.as_ref(), ""),
                other => panic!("expected Preview(Some), got {other:?}"),
            }
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_fetch_rfc8970_preview_lazy_nil() {
    // RFC 8970 §4.1: with the LAZY modifier, a preview the server has not
    // generated yet is returned as NIL.
    match Response::parse(b"* 1 FETCH (UID 1 PREVIEW NIL)\r\n") {
        Ok((_, Response::Fetch(1, attrs))) => {
            assert_eq!(attrs.len(), 2);
            assert!(matches!(attrs[0], AttributeValue::Uid(1)));
            assert!(matches!(attrs[1], AttributeValue::Preview(None)));
        }
        rsp => panic!("unexpected response {rsp:?}"),
    }
}

#[test]
fn test_internaldate_nil_does_not_parse() {
    for input in [
        &b"* 1 FETCH (INTERNALDATE NIL)\r\n"[..],
        &b"* 1 FETCH (UID 7 INTERNALDATE NIL)\r\n"[..],
        &b"* 1 FETCH (INTERNALDATE nil)\r\n"[..],
    ] {
        assert!(
            Response::parse(input).is_err(),
            "INTERNALDATE NIL is not valid: {input:?}"
        );
    }
}
