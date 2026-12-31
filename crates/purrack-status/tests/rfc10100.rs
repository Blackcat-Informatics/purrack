// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The examples and test vectors of RFC 10100.

use purrack_exchange::UnixTime;
use purrack_sdjwt::{KeyBinding, Policy, SdJwt};
use purrack_status::{Freshness, Reference, Status, StatusList, StatusListToken, Trust};

/// The SD-JWT of section 6.2.
const CREDENTIAL: &str = "\
    eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImV4YW1wbGUrc2Qtand0In0.eyJfc2QiOiBbIkh2cktYNmZQVjB2OUtf\
    eUNWRkJpTEZIc01heGNEXzExNEVtNlZUOHgxbGciXSwgImlzcyI6ICJodHRwczovL2V4YW1wbGUuY29tL2lzc3Vl\
    ciIsICJpYXQiOiAxNjgzMDAwMDAwLCAiZXhwIjogMTg4MzAwMDAwMCwgInN1YiI6ICI2YzVjMGE0OS1iNTg5LTQz\
    MWQtYmFlNy0yMTkxMjJhOWVjMmMiLCAic3RhdHVzIjogeyJzdGF0dXNfbGlzdCI6IHsiaWR4IjogMCwgInVyaSI6\
    ICJodHRwczovL2V4YW1wbGUuY29tL3N0YXR1c2xpc3RzLzEifX0sICJfc2RfYWxnIjogInNoYS0yNTYifQ.-kgS-\
    R-Z4DEDlqb8kb6381_gHHNatsoF1fcVKZk3M06CrnV8F8k9d2w2V_YAOvgcb0f11FqDFezXBXH30d4vcw~WyIyR0\
    xDNDJzS1F2ZUNmR2ZyeU5STjl3IiwgInN0cmVldF9hZGRyZXNzIiwgIlNjaHVsc3RyLiAxMiJd~WyJlbHVWNU9nM\
    2dTTklJOEVZbnN4QV9BIiwgImxvY2FsaXR5IiwgIlNjaHVscGZvcnRhIl0~WyI2SWo3dE0tYTVpVlBHYm9TNXRtd\
    lZBIiwgInJlZ2lvbiIsICJTYWNoc2VuLUFuaGFsdCJd~WyJlSThaV205UW5LUHBOUGVOZW5IZGhRIiwgImNvdW50\
    cnkiLCAiREUiXQ~WyJRZ19PNjR6cUF4ZTQxMmExMDhpcm9BIiwgImFkZHJlc3MiLCB7Il9zZCI6IFsiNnZoOWJxL\
    XpTNEdLTV83R3BnZ1ZiWXp6dTZvT0dYcm1OVkdQSFA3NVVkMCIsICI5Z2pWdVh0ZEZST0NnUnJ0TmNHVVhtRjY1c\
    mRlemlfNkVyX2o3NmttWXlNIiwgIktVUkRQaDRaQzE5LTN0aXotRGYzOVY4ZWlkeTFvVjNhM0gxRGEyTjBnODgiL\
    CAiV045cjlkQ0JKOEhUQ3NTMmpLQVN4VGpFeVc1bTV4NjVfWl8ycm8yamZYTSJdfV0~";

/// The signed list of section 8.2.
const TOKEN: &str = "\
    eyJhbGciOiJFUzI1NiIsImtpZCI6IjEyIiwidHlwIjoic3RhdHVzbGlzdCtqd3QifQ.eyJleHAiOjIyOTE3MjAxN\
    zAsImlhdCI6MTY4NjkyMDE3MCwiaXNzIjoiaHR0cHM6Ly9leGFtcGxlLmNvbSIsInN0YXR1c19saXN0Ijp7ImJpd\
    HMiOjEsImxzdCI6ImVOcmJ1UmdBQWhjQlhRIn0sInN1YiI6Imh0dHBzOi8vZXhhbXBsZS5jb20vc3RhdHVzbGlzd\
    HMvMSIsInR0bCI6NDMyMDB9.2lKUUNG503R9htu4aHAYi7vjmr3sgApbfoDvPrl65N3URUO1EYqqQl45Jfzd-Av4\
    QzlKa3oVALpLwOEUOq-U_g";

/// The list of 1 bit for each status, appendix C.1.
const LIST_1: &str = "\
    eNrt3AENwCAMAEGogklACtKQPg9LugC9k_ACvreiogEAAKkeCQAAAAAAAAAAAAAAAAAAAIBylgQAAAAAAAAAAAAA\
    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAXG9IAAAAAAAAAPwsJAAAAAAAAAAAAAAAvhsSAAAAAAAAAAAA\
    7KpLAAAAAAAAAAAAAAAAAAAAAJsLCQAAAAAAAAAAADjelAAAAAAAAAAAKjDMAQAAAACAZC8L2AEb";

/// The indexes in that list whose status is not 0.
const SET_1: &[(u64, u8)] = &[
    (0, 1),
    (1_993, 1),
    (25_460, 1),
    (159_495, 1),
    (495_669, 1),
    (554_353, 1),
    (645_645, 1),
    (723_232, 1),
    (854_545, 1),
    (934_534, 1),
    (1_000_345, 1),
];

/// The list of 2 bits for each status, appendix C.2.
const LIST_2: &str = "\
    eNrt2zENACEQAEEuoaBABP5VIO01fCjIHTMStt9ovGVIAAAAAABAbiEBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\
    AAAAAAAAAEB5WwIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\
    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAID0ugQAAAAAAAAAAAAAAAAAQG12SgAAAAAAAAAAAAAAAAAAAAAAAAAA\
    AOCSIQEAAAAAAAAAAAAAAAAAAAAAAAD8ExIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwJEuAQAAAAAA\
    AAAAAAAAAAAAAAAAAMB9SwIAAAAAAAAAAAAAAAAAAACoYUoAAAAAAAAAAAAAAEBqH81gAQw";

/// The indexes in that list whose status is not 0.
const SET_2: &[(u64, u8)] = &[
    (0, 1),
    (1_993, 2),
    (25_460, 1),
    (159_495, 3),
    (495_669, 1),
    (554_353, 1),
    (645_645, 2),
    (723_232, 1),
    (854_545, 1),
    (934_534, 2),
    (1_000_345, 3),
];

/// The list of 4 bits for each status, appendix C.3.
const LIST_4: &str = "\
    eNrt0EENgDAQADAIHwImkIIEJEwCUpCEBBQRHOy35Li1EjoOQGabAgAAAAAAAAAAAAAAAAAAACC1SQEAAAAAAAAA\
    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\
    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\
    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABA\
    DrsCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\
    AADoxaEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\
    AAAAAAAAAAAAAAAAAAAAAIIoCgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACArpwK\
    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGhqVkAzlwIAAAAAiGVRAAAAAAAAAAAAAAAAAAAA\
    AAAAAAAAAAAAAAAAAAAAAABx3AoAgLpVAQAAAAAAAAAAAAAAwM89rwMAAAAAAAAAAAjsA9xMBMA";

/// The indexes in that list whose status is not 0.
const SET_4: &[(u64, u8)] = &[
    (0, 1),
    (1_993, 2),
    (35_460, 3),
    (459_495, 4),
    (595_669, 5),
    (754_353, 6),
    (845_645, 7),
    (923_232, 8),
    (924_445, 9),
    (934_534, 10),
    (1_004_534, 11),
    (1_000_345, 12),
    (1_030_203, 13),
    (1_030_204, 14),
    (1_030_205, 15),
];

/// Every status of the list, so a wrong order of the bits shows at an index that should be 0.
#[test]
fn a_list_has_the_statuses_of_the_vector_and_no_other() {
    for (bits, lst, set) in [(1, LIST_1, SET_1), (2, LIST_2, SET_2), (4, LIST_4, SET_4)] {
        let list = StatusList::read(bits, lst, 1 << 20).unwrap();
        let found = (0..1 << 20).filter_map(|index| {
            let status = list.status(index).unwrap();
            (status != Status::Valid).then_some((index, status))
        });
        let mut expected: Vec<_> = set.iter().map(|&(at, value)| (at, value.into())).collect();
        expected.sort_unstable_by_key(|&(at, _)| at);
        assert_eq!(found.collect::<Vec<_>>(), expected, "{bits} bits");
        assert!(list.status(1 << 20).is_err(), "{bits} bits");
    }
}

/// The path of a verifier: the credential, the reference in it, the signed list, the status.
///
/// The RFC gives no key for its signatures, so this test accepts them.
#[test]
fn the_credential_of_the_example_is_revoked_by_the_list_of_the_example() {
    let now = UnixTime::from_micros(1_700_000_000_000_000);
    let policy = Policy {
        algorithms: &["ES256"],
        types: &["example+sd-jwt"],
        required: &["iss", "exp", "status"],
        now,
        leeway: 0,
        issuer: &|_| true,
    };
    let credential = SdJwt::parse(CREDENTIAL).unwrap();
    let seen = credential.verify(&policy, "https://shop.test", KeyBinding::NotRequired);
    let reference = Reference::of(seen.unwrap().claims(), "https://example.com/issuer")
        .unwrap()
        .unwrap();
    assert_eq!(reference.uri(), "https://example.com/statuslists/1");
    assert_eq!(reference.index(), 0);

    let trust = Trust {
        algorithms: &["ES256"],
        credential_issuer: "https://example.com/issuer",
        issuer: &|token| {
            token
                .protected_header()
                .get("kid")
                .is_some_and(|kid| kid.as_str() == Some("12"))
        },
        max_list_bytes: 2,
    };
    let token = StatusListToken::read(TOKEN, &trust).unwrap();
    assert_eq!(token.issued_at(), 1_686_920_170);
    let freshness = Freshness {
        now,
        leeway: 0,
        max_age: 20_000_000,
        newest: None,
    };
    assert_eq!(token.status(&reference, &freshness), Ok(Status::Invalid));
}
