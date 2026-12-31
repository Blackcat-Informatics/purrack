// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The certificate that a signed header names, and what it permits.
//!
//! OpenSSL 4.1.1 made the certificates below for synthetic subjects. Each is valid from
//! 2026-01-01 00:00:00 to 2028-02-29 23:59:59. Except for `CURVE`, their key is that of
//! appendix A.3 of RFC 7515.

#![expect(clippy::unwrap_used, reason = "a failed step fails its test")]

use purrack_attestation::{
    Attestation, IssuerCertificate, IssuerCertificateError, Kind, PublicBody,
};
use purrack_exchange::{Entropy, Unavailable, UnixTime};
use purrack_sdjwt::{Es256SigningKey, Issuance, Jws, KeyBinding, Policy, SdJwt, SdJwtError};
use purrdf_lex::json::{self, Object, Value};
use thin_rust_base64::{Whitespace, decode_to_slice, decoded_len, encode_url_to_slice};
use thin_rust_sha2::Sha256;

/// subject=C=DE,O=Synthetic Ages GmbH,organizationIdentifier=VATDE-123456789,CN=Ages
const SEAL: &str = "\
MIIBwjCCAWigAwIBAgIUeHJAY4kulJaSfAiDKz8q4Ch1R84wCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjBUMQswCQYDVQQGEwJERTEcMBoGA1UECgwTU3ludGhldGljIEFnZXMgR21iSDEYMBYGA1UE\
YQwPVkFUREUtMTIzNDU2Nzg5MQ0wCwYDVQQDDARBZ2VzMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEf83OJ3D2\
xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEXH8UTNG72bfocs3+257rn0s2ldbqkLJK2KRiMohYjlraMsMCowGAYD\
VR0RBBEwD4INcHJvdmlkZXIudGVzdDAOBgNVHQ8BAf8EBAMCBkAwCgYIKoZIzj0EAwIDSAAwRQIhAJ116sKUKDnq\
Ji7d2Nm2gONEiY3+wn04L5gi5vNr010QAiBESJwB+HaD8YvcCwMxIjaHp+A0BoRj96jZyGtXehQxkw==\
";

/// subject=C=FR,CN=Zoé Exemple
const PERSON: &str = "\
MIIBkjCCATigAwIBAgIUTSNz2/3ERjYG6OQFt/mto5GS3NAwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAkMQswCQYDVQQGEwJGUjEVMBMGA1UEAwwMWm/DqSBFeGVtcGxlMFkwEwYHKoZIzj0CAQYI\
KoZIzj0DAQcDQgAEf83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEXH8UTNG72bfocs3+257rn0s2ldbqkL\
JK2KRiMohYjlraMsMCowGAYDVR0RBBEwD4INcHJvdmlkZXIudGVzdDAOBgNVHQ8BAf8EBAMCBsAwCgYIKoZIzj0E\
AwIDSAAwRQIhANJZt5WXCJ4o31aZKtOIS0G/nPa49LNKslX09Qpj7p8VAiBqu89WwAL+yVZkleONd87L8jIcyjJ5\
hgu9LZEfWpmmjw==\
";

/// subject=CN=Plain
const PLAIN: &str = "\
MIIBfjCCASSgAwIBAgIUQPMoqYVenJZSI44bAXJzlaPj5xgwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAQMQ4wDAYDVQQDDAVQbGFpbjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABH/Nzidw9sRd\
QYPL7m/bS3tYBzM1e+nvE7rPbjx70VRFx/FEzRu9m36HLN/tue659LNpXW6pCyStikYjKIWI5a2jLDAqMBgGA1Ud\
EQQRMA+CDXByb3ZpZGVyLnRlc3QwDgYDVR0PAQH/BAQDAgeAMAoGCCqGSM49BAMCA0gAMEUCIQDLdx1Vgti4xEOw\
Eau0lhFFoIVZ+LZaaJF+39/mCoCYbQIgcSU8tArG9rzrj3rI+JjxO/dBzXTlHMvN8QMC178VQRc=\
";

/// subject=C=DE,CN=Agree
const AGREE: &str = "\
MIIBizCCATGgAwIBAgIUbwO3i6VbdX8dT2kBO2VxGhu5e+UwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAdMQswCQYDVQQGEwJERTEOMAwGA1UEAwwFQWdyZWUwWTATBgcqhkjOPQIBBggqhkjOPQMB\
BwNCAAR/zc4ncPbEXUGDy+5v20t7WAczNXvp7xO6z248e9FURcfxRM0bvZt+hyzf7bnuufSzaV1uqQskrYpGIyiF\
iOWtoywwKjAYBgNVHREEETAPgg1wcm92aWRlci50ZXN0MA4GA1UdDwEB/wQEAwIDiDAKBggqhkjOPQQDAgNIADBF\
AiBl/AbX+E0l4y5XjEPtzmCoaT75cntpVbwVEJ6L+cHsoAIhAIodCkpM3kSBwDOas+YOQ0WtYmwNa3kSrkGeBt04\
AZg+\
";

/// subject=C=DE,CN=Authority
const AUTHORITY: &str = "\
MIIBjzCCATWgAwIBAgIUQH4zZZetYGJLu4WTeMM/JMp+zxwwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAhMQswCQYDVQQGEwJERTESMBAGA1UEAwwJQXV0aG9yaXR5MFkwEwYHKoZIzj0CAQYIKoZI\
zj0DAQcDQgAEf83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEXH8UTNG72bfocs3+257rn0s2ldbqkLJK2K\
RiMohYjlraMsMCowGAYDVR0RBBEwD4INcHJvdmlkZXIudGVzdDAOBgNVHQ8BAf8EBAMCAkQwCgYIKoZIzj0EAwID\
SAAwRQIhALrQft8dulendtjHqMj8CEey09ciWABfdFSPl8/nhpErAiBHtVZZaa54NvTIyfVHXJ8IVB50OyvjfxCw\
No3EEWc0nA==\
";

/// subject=C=DE,CN=Curve
const CURVE: &str = "\
MIIBmDCCAT6gAwIBAgIUWXnoRFi8tzTh+vnyagfCPMvVKIMwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAdMQswCQYDVQQGEwJERTEOMAwGA1UEAwwFQ3VydmUwdjAQBgcqhkjOPQIBBgUrgQQAIgNi\
AAQqOLsKaXNo2IoWM+B3VJyqe2qchepIlXw034gnqqEnoW1+Z17O6T2FP+fyF30X5Nwfi93QxRy7i87H0pBl7nVD\
AYBGLwgXheJ99fmv9saO71aRowqQQuH08hOI09dhWb+jHDAaMBgGA1UdEQQRMA+CDXByb3ZpZGVyLnRlc3QwCgYI\
KoZIzj0EAwIDSAAwRQIhAKEda1CeALnS6vzc/uL6KbKOx7WabLB5T/Lu4xgpo3pUAiA06SCUW1uJ6HX6mU127bdE\
CLpR+O3geWvZwAan4Cswaw==\
";

/// subject=C=DE,OU=Unit
const UNIT_ONLY: &str = "\
MIIBijCCATCgAwIBAgIUBX3dF6uJeNAmBwYBCUGVBGCknhkwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAcMQswCQYDVQQGEwJERTENMAsGA1UECwwEVW5pdDBZMBMGByqGSM49AgEGCCqGSM49AwEH\
A0IABH/Nzidw9sRdQYPL7m/bS3tYBzM1e+nvE7rPbjx70VRFx/FEzRu9m36HLN/tue659LNpXW6pCyStikYjKIWI\
5a2jLDAqMBgGA1UdEQQRMA+CDXByb3ZpZGVyLnRlc3QwDgYDVR0PAQH/BAQDAgeAMAoGCCqGSM49BAMCA0gAMEUC\
IQD+EZzHVGo/vM9Q1UbOsd33uNGBkrv6Be71k/7XRyY6PAIgeb6WYo1s+tbu91S/aia59NgarLgNTdouHi7IEk7S\
/68=\
";

/// subject=C=DE,CN=Enciphered
const ENC_ONLY: &str = "\
MIIBkDCCATagAwIBAgIUecCveBHkpsgZM8tHc0V11wtulf4wCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAiMQswCQYDVQQGEwJERTETMBEGA1UEAwwKRW5jaXBoZXJlZDBZMBMGByqGSM49AgEGCCqG\
SM49AwEHA0IABH/Nzidw9sRdQYPL7m/bS3tYBzM1e+nvE7rPbjx70VRFx/FEzRu9m36HLN/tue659LNpXW6pCySt\
ikYjKIWI5a2jLDAqMBgGA1UdEQQRMA+CDXByb3ZpZGVyLnRlc3QwDgYDVR0PAQH/BAQDAgUgMAoGCCqGSM49BAMC\
A0gAMEUCIFIx/zsHpGxWFXUSHl/E88KFnkN99GHE+M5sMyJiwdAPAiEA2B3rU5p/AP/hNwfp2bD5mmrCVHJcFw+H\
/IwGD3V+ysg=\
";

/// subject=C=DE,CN=Everything
const ALL_BITS: &str = "\
MIIBkTCCATagAwIBAgIUIzK2Vur8ezVPU2eYOs4WdKnVkD4wCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAiMQswCQYDVQQGEwJERTETMBEGA1UEAwwKRXZlcnl0aGluZzBZMBMGByqGSM49AgEGCCqG\
SM49AwEHA0IABH/Nzidw9sRdQYPL7m/bS3tYBzM1e+nvE7rPbjx70VRFx/FEzRu9m36HLN/tue659LNpXW6pCySt\
ikYjKIWI5a2jLDAqMBgGA1UdEQQRMA+CDXByb3ZpZGVyLnRlc3QwDgYDVR0PAQH/BAQDAgXgMAoGCCqGSM49BAMC\
A0kAMEYCIQCq/46tXI6NLy4t2CJw00Zl18TVGlzdZy+h0PnWu9iCXwIhALt5ByN7A1nkymXaAjFo2fe/afCO5SyI\
pp7mol32DgTo\
";

/// subject=C=DE,CN=Person Data
const PID_PROVIDER: &str = "\
MIIBtzCCAVygAwIBAgIUBVQ5ijKOP8He7Pp4ye9FpOBH30swCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAjMQswCQYDVQQGEwJERTEUMBIGA1UEAwwLUGVyc29uIERhdGEwWTATBgcqhkjOPQIBBggq\
hkjOPQMBBwNCAAR/zc4ncPbEXUGDy+5v20t7WAczNXvp7xO6z248e9FURcfxRM0bvZt+hyzf7bnuufSzaV1uqQsk\
rYpGIyiFiOWto1EwTzAYBgNVHREEETAPgg1wcm92aWRlci50ZXN0MA4GA1UdDwEB/wQEAwIGQDAjBggrBgEFBQcB\
AwQXMBUwEwYGBACORgEGMAkGBwQAi+xOAQEwCgYIKoZIzj0EAwIDSQAwRgIhAPAtPYgeTW0Ij2sIGFRDFFiDkdWJ\
k0RziGjTRQlh/DLmAiEAu8RAjzowjzPPxa3Spneazb6KVitCETxvvPI+zMspnBM=\
";

/// subject=C=DE,CN=Wallet
const WALLET: &str = "\
MIIBsDCCAVegAwIBAgIUUIU7ChxpIKx/+dJFNLWtssQyysQwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAeMQswCQYDVQQGEwJERTEPMA0GA1UEAwwGV2FsbGV0MFkwEwYHKoZIzj0CAQYIKoZIzj0D\
AQcDQgAEf83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEXH8UTNG72bfocs3+257rn0s2ldbqkLJK2KRiMo\
hYjlraNRME8wGAYDVR0RBBEwD4INcHJvdmlkZXIudGVzdDAOBgNVHQ8BAf8EBAMCBkAwIwYIKwYBBQUHAQMEFzAV\
MBMGBgQAjkYBBjAJBgcEAIvsTgECMAoGCCqGSM49BAMCA0cAMEQCIADbY9l2mP1KKlFTTGsjqZGvJfQyqrJgKzer\
3lWUgjGsAiBvhwUEJCB9L3FN/Bx362qmk36zP2BXsbLsTnL2E32rxw==\
";

/// subject=C=DE,CN=Qualified
const QUALIFIED: &str = "\
MIIBvjCCAWSgAwIBAgIUQKwKPOvj1AIIw2U4rbdrof9YLuQwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAhMQswCQYDVQQGEwJERTESMBAGA1UEAwwJUXVhbGlmaWVkMFkwEwYHKoZIzj0CAQYIKoZI\
zj0DAQcDQgAEf83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEXH8UTNG72bfocs3+257rn0s2ldbqkLJK2K\
RiMohYjlraNbMFkwGAYDVR0RBBEwD4INcHJvdmlkZXIudGVzdDAOBgNVHQ8BAf8EBAMCBkAwLQYIKwYBBQUHAQME\
ITAfMAgGBgQAjkYBATATBgYEAI5GAQYwCQYHBACORgEGAjAKBggqhkjOPQQDAgNIADBFAiEAgGyrV3lkS3YP1QxL\
cWg1PZZ6pdJYbBLA6B/9cNtwsOoCIAf5TNIU8G4lscQfychVktnleUE6TQm+fNBnoMb40RBN\
";

/// subject=C=DE,CN=Website
const WEBSITE: &str = "\
MIIBvDCCAWKgAwIBAgIUXZ8hsJ+BZNoFuj5OBGxNGddlELQwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAfMQswCQYDVQQGEwJERTEQMA4GA1UEAwwHV2Vic2l0ZTBZMBMGByqGSM49AgEGCCqGSM49\
AwEHA0IABH/Nzidw9sRdQYPL7m/bS3tYBzM1e+nvE7rPbjx70VRFx/FEzRu9m36HLN/tue659LNpXW6pCyStikYj\
KIWI5a2jWzBZMBgGA1UdEQQRMA+CDXByb3ZpZGVyLnRlc3QwDgYDVR0PAQH/BAQDAgZAMC0GCCsGAQUFBwEDBCEw\
HzAIBgYEAI5GAQEwEwYGBACORgEGMAkGBwQAjkYBBgMwCgYIKoZIzj0EAwIDSAAwRQIgMaGRn13TNM+NnG7Qs3lI\
CMQb2Cojx+9HA41k2bBqBtACIQCa32BwZ0WQfV3idXbyEu3CZw9ksVNLplAyGMA4CKeuRg==\
";

/// subject=C=CH,CN=Elsewhere
const ELSEWHERE: &str = "\
MIIBujCCAV+gAwIBAgIUPFxr7XyUFUV5RQKYhCwdJDsXSd0wCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAhMQswCQYDVQQGEwJDSDESMBAGA1UEAwwJRWxzZXdoZXJlMFkwEwYHKoZIzj0CAQYIKoZI\
zj0DAQcDQgAEf83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEXH8UTNG72bfocs3+257rn0s2ldbqkLJK2K\
RiMohYjlraNWMFQwGAYDVR0RBBEwD4INcHJvdmlkZXIudGVzdDAOBgNVHQ8BAf8EBAMCBkAwKAYIKwYBBQUHAQME\
HDAaMAgGBgQAjkYBATAOBgYEAI5GAQcwBBMCQ0gwCgYIKoZIzj0EAwIDSQAwRgIhAIzjf41vMOhXWArRleur2pbI\
ioMaw0V0+lfGmTIEM5uGAiEA2TmGVoOgOgjzii8SkoLU6p60+azwtojmPBpcPqMSjd0=\
";

/// subject=C=FR,CN=Body
const BODY: &str = "\
MIIB1zCCAX2gAwIBAgIUA4X6FkNwd8BlhPjnuA5Hib4xo60wCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAcMQswCQYDVQQGEwJGUjENMAsGA1UEAwwEQm9keTBZMBMGByqGSM49AgEGCCqGSM49AwEH\
A0IABH/Nzidw9sRdQYPL7m/bS3tYBzM1e+nvE7rPbjx70VRFx/FEzRu9m36HLN/tue659LNpXW6pCyStikYjKIWI\
5a2jeTB3MBgGA1UdEQQRMA+CDXByb3ZpZGVyLnRlc3QwDgYDVR0PAQH/BAQDAgZAMEsGCCsGAQUFBwEDBD8wPTAI\
BgYEAI5GAQEwMQYHBACL7E4BAzAmEwJGUgwMT1U9UsOpZ2lzdHJlDBJodHRwczovL2xhdy50ZXN0LzEwCgYIKoZI\
zj0EAwIDSAAwRQIgSd9BcxOlCr+qAcM03EpQSa8Dps26mSm9QFOoaTmpYxwCIQDtsabSKyLlIeRjTn3tbgCPT2MQ\
CCCZnSaPtTjnrPaLqQ==\
";

/// subject=C=FR,CN=Lawless
const LAWLESS: &str = "\
MIIByDCCAW2gAwIBAgIUbJGvVUq4+grE7bxgyCGcOqAf3okwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAfMQswCQYDVQQGEwJGUjEQMA4GA1UEAwwHTGF3bGVzczBZMBMGByqGSM49AgEGCCqGSM49\
AwEHA0IABH/Nzidw9sRdQYPL7m/bS3tYBzM1e+nvE7rPbjx70VRFx/FEzRu9m36HLN/tue659LNpXW6pCyStikYj\
KIWI5a2jZjBkMBgGA1UdEQQRMA+CDXByb3ZpZGVyLnRlc3QwDgYDVR0PAQH/BAQDAgZAMDgGCCsGAQUFBwEDBCww\
KjAIBgYEAI5GAQEwHgYHBACL7E4BAzATEwJGUgwLT1U9UmVnaXN0ZXIMADAKBggqhkjOPQQDAgNJADBGAiEAwpbq\
IDqg5jZGMhWPq6gM/A5yl4CG9w6XaKBQMiN+AqYCIQDH39ByMD0cv6ogjX8Vnf8AZ290jd+1scDF/EIiwhEw2Q==\
";

/// subject=C=FR,CN=Unqualified
const UNQUALIFIED_BODY: &str = "\
MIIB0zCCAXmgAwIBAgIUGDBk3xkFhh6gxzBlDDLxvTikNbgwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAjMQswCQYDVQQGEwJGUjEUMBIGA1UEAwwLVW5xdWFsaWZpZWQwWTATBgcqhkjOPQIBBggq\
hkjOPQMBBwNCAAR/zc4ncPbEXUGDy+5v20t7WAczNXvp7xO6z248e9FURcfxRM0bvZt+hyzf7bnuufSzaV1uqQsk\
rYpGIyiFiOWto24wbDAYBgNVHREEETAPgg1wcm92aWRlci50ZXN0MA4GA1UdDwEB/wQEAwIGQDBABggrBgEFBQcB\
AwQ0MDIwMAYHBACL7E4BAzAlEwJFVQwLT1U9UmVnaXN0ZXIMEmh0dHBzOi8vbGF3LnRlc3QvMTAKBggqhkjOPQQD\
AgNIADBFAiEAixVQGKs4Acj3oOmzcyYOVL1pCR2L8uh5bLX4lPKBxzwCIEvYi5AeL884mPBQASE0yynqnFsx6snE\
hSdoepkiRJSQ\
";

/// subject=C=DE,CN=Signature
const SIGNATURE: &str = "\
MIIBvjCCAWSgAwIBAgIUWEUZ6pqlECz7RmoP4ikxgopYGC0wCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAhMQswCQYDVQQGEwJERTESMBAGA1UEAwwJU2lnbmF0dXJlMFkwEwYHKoZIzj0CAQYIKoZI\
zj0DAQcDQgAEf83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEXH8UTNG72bfocs3+257rn0s2ldbqkLJK2K\
RiMohYjlraNbMFkwGAYDVR0RBBEwD4INcHJvdmlkZXIudGVzdDAOBgNVHQ8BAf8EBAMCBkAwLQYIKwYBBQUHAQME\
ITAfMAgGBgQAjkYBATATBgYEAI5GAQYwCQYHBACORgEGATAKBggqhkjOPQQDAgNIADBFAiB93mMLW/kmwhWsHAbm\
5/ZvKN0nT0iVarBXTUmpA56u1gIhAIqU0dIMuacJlf34B2G8+B9Av4GVMi4siauSBnIrRtMh\
";

/// subject=C=DE,CN=No Type
const NO_TYPE: &str = "\
MIIBszCCAVmgAwIBAgIULMgVnP9AzzX1UKK4DjP2zE7VsbkwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAfMQswCQYDVQQGEwJERTEQMA4GA1UEAwwHTm8gVHlwZTBZMBMGByqGSM49AgEGCCqGSM49\
AwEHA0IABH/Nzidw9sRdQYPL7m/bS3tYBzM1e+nvE7rPbjx70VRFx/FEzRu9m36HLN/tue659LNpXW6pCyStikYj\
KIWI5a2jUjBQMBgGA1UdEQQRMA+CDXByb3ZpZGVyLnRlc3QwDgYDVR0PAQH/BAQDAgZAMCQGCCsGAQUFBwEDBBgw\
FjAIBgYEAI5GAQEwCgYGBACORgEGMAAwCgYIKoZIzj0EAwIDSAAwRQIhAPOQFWjkmUnKOIw2l7sYETrIYx8Ggc/0\
36m2eBOIFWDZAiBDrMu6BdEORDCFi5QcI6B9zgRs+JPklrlOuFEmWCpOXg==\
";

/// subject=C=DE,CN=Two Types
const TWO_TYPES: &str = "\
MIIBxzCCAW2gAwIBAgIUYRcj0Gkd6TzODIlvdIAy09E+UtswCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAhMQswCQYDVQQGEwJERTESMBAGA1UEAwwJVHdvIFR5cGVzMFkwEwYHKoZIzj0CAQYIKoZI\
zj0DAQcDQgAEf83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEXH8UTNG72bfocs3+257rn0s2ldbqkLJK2K\
RiMohYjlraNkMGIwGAYDVR0RBBEwD4INcHJvdmlkZXIudGVzdDAOBgNVHQ8BAf8EBAMCBkAwNgYIKwYBBQUHAQME\
KjAoMAgGBgQAjkYBATAcBgYEAI5GAQYwEgYHBACORgEGAQYHBACORgEGAjAKBggqhkjOPQQDAgNIADBFAiBvwqSQ\
bqumRFhvUBRP/FkcCMMqzYzCFmVJjW7IQcNXDwIhANeQ05Gd0GrVmH4Yvhw3rVXcB2OURxp91aIzle6R6J1w\
";

/// subject=C=DE,CN=Two Roles
const TWO_ROLES: &str = "\
MIIBvTCCAWOgAwIBAgIUHW/NaofrEi/2mhsGX8SZ3dgcjwwwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAhMQswCQYDVQQGEwJERTESMBAGA1UEAwwJVHdvIFJvbGVzMFkwEwYHKoZIzj0CAQYIKoZI\
zj0DAQcDQgAEf83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEXH8UTNG72bfocs3+257rn0s2ldbqkLJK2K\
RiMohYjlraNaMFgwGAYDVR0RBBEwD4INcHJvdmlkZXIudGVzdDAOBgNVHQ8BAf8EBAMCBkAwLAYIKwYBBQUHAQME\
IDAeMBwGBgQAjkYBBjASBgcEAIvsTgEBBgcEAIvsTgECMAoGCCqGSM49BAMCA0gAMEUCIEk3HN5ILZd0rlrVg9Bu\
ckj1Z2fqOqRLV0xNp/3MyKNOAiEAotegv8iOQ6Uizat4vS3oI6ITT9+Bl4mzHySeSopmxo8=\
";

/// subject=C=FR,CN=Two Bodies
const TWO_BODIES: &str = "\
MIICETCCAbagAwIBAgIUQyaHqnzpgsoh75C6RxBpTtqNGXwwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAiMQswCQYDVQQGEwJGUjETMBEGA1UEAwwKVHdvIEJvZGllczBZMBMGByqGSM49AgEGCCqG\
SM49AwEHA0IABH/Nzidw9sRdQYPL7m/bS3tYBzM1e+nvE7rPbjx70VRFx/FEzRu9m36HLN/tue659LNpXW6pCySt\
ikYjKIWI5a2jgaswgagwGAYDVR0RBBEwD4INcHJvdmlkZXIudGVzdDAOBgNVHQ8BAf8EBAMCBkAwfAYIKwYBBQUH\
AQMEcDBuMAgGBgQAjkYBATAwBgcEAIvsTgEDMCUTAkZSDAtPVT1SZWdpc3RlcgwSaHR0cHM6Ly9sYXcudGVzdC8x\
MDAGBwQAi+xOAQMwJRMCRlIMC09VPVJlZ2lzdGVyDBJodHRwczovL2xhdy50ZXN0LzEwCgYIKoZIzj0EAwIDSQAw\
RgIhAORboKDf9PBOSSWmiRtx/aGkhNOrluhxdG0PQA7pjyY8AiEAige+u357QTFZpxH27N6MLkL1ZUVy5dT5sDs2\
O00G9ig=\
";

/// subject=C=FR,CN=Long Law
const LONG_LAW: &str = "\
MIICbjCCAhWgAwIBAgIUG//jJL5B6Tc6moTjGZ9Ux4OU3icwCgYIKoZIzj0EAwIwQDELMAkGA1UEBhMCREUxGDAW\
BgNVBAoMD1N5bnRoZXRpYyBUcnVzdDEXMBUGA1UEAwwOU3ludGhldGljIFJvb3QwHhcNMjYwMTAxMDAwMDAwWhcN\
MjgwMjI5MjM1OTU5WjAgMQswCQYDVQQGEwJGUjERMA8GA1UEAwwITG9uZyBMYXcwWTATBgcqhkjOPQIBBggqhkjO\
PQMBBwNCAAR/zc4ncPbEXUGDy+5v20t7WAczNXvp7xO6z248e9FURcfxRM0bvZt+hyzf7bnuufSzaV1uqQskrYpG\
IyiFiOWto4IBCzCCAQcwGAYDVR0RBBEwD4INcHJvdmlkZXIudGVzdDAOBgNVHQ8BAf8EBAMCBkAwgdoGCCsGAQUF\
BwEDBIHNMIHKMAgGBgQAjkYBATCBvQYHBACL7E4BAzCBsRMCRVUMC09VPVJlZ2lzdGVyDIGdaHR0cHM6Ly9sYXcu\
dGVzdC9hYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh\
YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh\
YWFhYWFhYWFhYWFhYTAKBggqhkjOPQQDAgNHADBEAiBEB3pFoRTjkPvwDUpEKImFZHxEBw639wIlYzpwYjBClgIg\
CWqUOmw6QJDIjal5+9hJh/vm8XH0jRDLH3I68ODaBGo=\
";

/// The private key of appendix A.3 of RFC 7515.
const D: [u8; 32] = [
    142, 155, 16, 158, 113, 144, 152, 191, 152, 4, 135, 223, 31, 93, 119, 233, 203, 41, 96, 110,
    190, 210, 38, 59, 95, 87, 194, 19, 223, 132, 244, 178,
];

const TYPE: Option<&str> = Some("QcType");
const COMPLIANCE: Option<&str> = Some("QcCompliance");
const BODIES: Option<&str> = Some("QcPSB");
const LAW: Option<&str> = Some("QcCClegislation");

struct Host;

impl Entropy for Host {
    fn fill(&self, out: &mut [u8]) -> Result<(), Unavailable> {
        out.fill(7);
        Ok(())
    }
}

fn der(text: &str) -> Vec<u8> {
    let mut der = vec![0; decoded_len(text.as_bytes(), Whitespace::Refuse).unwrap()];
    decode_to_slice(text.as_bytes(), Whitespace::Refuse, &mut der).unwrap();
    der
}

fn digest(text: &str) -> String {
    let mut out = vec![0; 43];
    encode_url_to_slice(&Sha256::digest(&der(text)), &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

fn chain(entries: &str) -> Value {
    json::read(entries).unwrap()
}

/// A header that names the certificate `text` by its digest.
fn header(text: &str) -> Object {
    Object::new()
        .with("x5u", "https://ages.test/certificate")
        .with("x5t#S256", digest(text))
}

/// A qualified attestation, signed by `scalar`, whose header names the certificate `text`.
fn attestation(text: &str, scalar: &[u8; 32]) -> SdJwt {
    let claims = json::read(
        r#"{"iss":"https://ages.test","vct":"urn:test:age:1","nbf":1789000000,"exp":1790600000,
            "sub":"s","shortLived":null,"category":"urn:etsi:esi:eaa:eu:qualified"}"#,
    );
    let issuance = Issuance {
        kind: "dc+sd-jwt",
        header: header(text),
        claims: claims.unwrap().as_object().unwrap().clone(),
        hideable: &[],
    };
    let key = Es256SigningKey::from_scalar(scalar).unwrap();
    issuance.sign(&key, &Host).unwrap()
}

#[test]
fn a_credential_holds_only_with_the_key_of_the_certificate_that_it_names() {
    let mut other = D;
    other[31] ^= 1;
    for (signed, given, scalar, holds) in [
        (SEAL, SEAL, D, true),
        (SEAL, SEAL, other, false),
        // The same key, in a certificate that the header does not name.
        (SEAL, PERSON, D, false),
        // A certificate for a key on P-384.
        (CURVE, CURVE, D, false),
    ] {
        let der = der(given);
        let issuer = |signed: &Jws<'_>| {
            IssuerCertificate::read(signed.protected_header(), &der)
                .ok()
                .and_then(|certificate| certificate.key())
                .is_some_and(|key| key.has_signed(signed))
        };
        let policy = Policy {
            algorithms: &["ES256"],
            types: &["dc+sd-jwt"],
            required: &["iss", "vct"],
            now: UnixTime::from_micros(1_790_000_000_000_000),
            leeway: 0,
            issuer: &issuer,
        };
        let sent = attestation(signed, &scalar);
        let seen = sent.verify(&policy, "https://shop.test", KeyBinding::NotRequired);
        if holds {
            Attestation::new(Kind::Qualified, seen.unwrap()).unwrap();
        } else {
            assert_eq!(seen.err(), Some(SdJwtError::IssuerSignature));
        }
    }
}

#[test]
fn each_name_in_the_header_must_be_that_of_the_certificate() {
    let der = der(SEAL);
    let both = |entries: &str| header(SEAL).with("x5c", chain(entries));
    let only = |name: &str, value: Value| Object::new().with(name, value);
    let other = IssuerCertificateError::Other;
    for (header, expected) in [
        (header(SEAL), None),
        (only("x5c", chain(&format!(r#"["{SEAL}"]"#))), None),
        (both(&format!(r#"["{SEAL}","{PLAIN}"]"#)), None),
        (
            both(&format!(r#"["{PLAIN}","{SEAL}"]"#)),
            Some(other("x5c")),
        ),
        (both("[]"), Some(other("x5c"))),
        (both("1"), Some(other("x5c"))),
        (header(PLAIN), Some(other("x5t#S256"))),
        (
            header(PLAIN).with("x5c", chain(&format!(r#"["{SEAL}"]"#))),
            Some(other("x5t#S256")),
        ),
        (only("x5t#S256", Value::from("AA")), Some(other("x5t#S256"))),
        (
            only("x5u", Value::from("https://ages.test/certificate")),
            Some(IssuerCertificateError::Unnamed),
        ),
    ] {
        assert_eq!(IssuerCertificate::read(&header, &der).err(), expected);
    }
}

#[test]
fn bytes_that_are_no_certificate_are_refused_even_if_the_header_names_them() {
    let header = Object::new().with("x5c", chain(r#"["MIAA"]"#));
    let error = IssuerCertificate::read(&header, &[0x30, 0x80, 0]).unwrap_err();
    assert!(matches!(error, IssuerCertificateError::Unreadable(_)));
}

#[test]
fn a_certificate_states_its_issuer_or_the_claims_do() {
    let claims = |text: &str| json::read(text).unwrap().as_object().unwrap().clone();
    let none = claims("{}");
    for (text, name, country, registration) in [
        (
            SEAL,
            "Synthetic Ages GmbH",
            Some("DE"),
            Some("VATDE-123456789"),
        ),
        (PERSON, "Zoé Exemple", Some("FR"), None),
        (PLAIN, "Plain", None, None),
    ] {
        let der = der(text);
        let certificate = IssuerCertificate::read(&header(text), &der).unwrap();
        assert_eq!(certificate.name(), Some(name));
        assert_eq!(certificate.country(), country);
        assert_eq!(certificate.registration(), registration);
        for kind in [Kind::Qualified, Kind::PublicSector] {
            let missing = IssuerCertificateError::Missing("issuing_country");
            let expected = if country.is_some() {
                Ok(())
            } else {
                Err(missing)
            };
            assert_eq!(certificate.check_issuer(kind, &none), expected);
            let stated = claims(r#"{"issuing_country":"DE"}"#);
            assert_eq!(certificate.check_issuer(kind, &stated), Ok(()));
        }
        for kind in [Kind::Pid, Kind::NonQualified] {
            assert_eq!(certificate.check_issuer(kind, &none), Ok(()));
        }
    }
}

/// A certificate with a subject of an organizational unit and a country only has no name for
/// its issuer, so a qualified or public-sector attestation must state the name in its claims.
#[test]
fn an_issuer_with_no_organization_or_common_name_states_its_name() {
    let der = der(UNIT_ONLY);
    let certificate = IssuerCertificate::read(&header(UNIT_ONLY), &der).unwrap();
    assert_eq!(certificate.name(), None);
    let none = json::read("{}").unwrap();
    let none = none.as_object().unwrap();
    let stated = json::read(r#"{"issuing_authority":"A"}"#).unwrap();
    let stated = stated.as_object().unwrap();
    for kind in [Kind::Qualified, Kind::PublicSector] {
        let missing = IssuerCertificateError::Missing("issuing_authority");
        assert_eq!(certificate.check_issuer(kind, none), Err(missing));
        assert_eq!(certificate.check_issuer(kind, stated), Ok(()));
    }
    for kind in [Kind::Pid, Kind::NonQualified] {
        assert_eq!(certificate.check_issuer(kind, none), Ok(()));
    }
}

/// The types of ETSI EN 319 412-2, table 1, and two certificates of no type.
#[test]
fn the_key_usage_decides_which_kinds_a_key_signs() {
    const EVERY: [Kind; 4] = [
        Kind::Qualified,
        Kind::PublicSector,
        Kind::Pid,
        Kind::NonQualified,
    ];
    for (name, text, permitted) in [
        ("A", SEAL, &EVERY[..]),
        ("B", PERSON, &EVERY),
        ("C", PLAIN, &EVERY[2..]),
        ("D", AGREE, &EVERY[3..]),
        ("E", ENC_ONLY, &[]),
        ("F", ALL_BITS, &EVERY[..]),
        ("an authority", AUTHORITY, &[]),
        ("no key usage", CURVE, &[]),
    ] {
        let der = der(text);
        let certificate = IssuerCertificate::read(&header(text), &der).unwrap();
        for kind in EVERY {
            let is_permitted = certificate.check_key_usage(kind).is_ok();
            assert_eq!(is_permitted, permitted.contains(&kind), "{name}: {kind:?}");
        }
    }
}

#[test]
fn the_statements_of_a_certificate_decide_which_kinds_its_subject_signs() {
    // The statement that refuses PID, a qualified attestation and a public-sector one.
    for (name, text, refused) in [
        (
            "a provider of PID",
            PID_PROVIDER,
            [None, COMPLIANCE, COMPLIANCE],
        ),
        (
            "a provider of wallets",
            WALLET,
            [TYPE, COMPLIANCE, COMPLIANCE],
        ),
        ("a qualified seal", QUALIFIED, [TYPE, None, BODIES]),
        ("a qualified website", WEBSITE, [TYPE, TYPE, TYPE]),
        ("another law", ELSEWHERE, [TYPE, LAW, LAW]),
        ("a public body", BODY, [TYPE, None, None]),
        ("a body with no law", LAWLESS, [TYPE, None, BODIES]),
        (
            "a body, not qualified",
            UNQUALIFIED_BODY,
            [TYPE, COMPLIANCE, COMPLIANCE],
        ),
        ("a qualified signature", SIGNATURE, [TYPE, None, BODIES]),
        ("an empty type", NO_TYPE, [TYPE, TYPE, TYPE]),
        ("two qualified types", TWO_TYPES, [TYPE, TYPE, TYPE]),
        ("PID and wallets", TWO_ROLES, [TYPE, COMPLIANCE, COMPLIANCE]),
        ("two sources", TWO_BODIES, [TYPE, None, BODIES]),
        ("a long law of the Union", LONG_LAW, [TYPE, None, None]),
        ("no statement", SEAL, [TYPE, COMPLIANCE, COMPLIANCE]),
    ] {
        let der = der(text);
        let certificate = IssuerCertificate::read(&header(text), &der).unwrap();
        let kinds = [Kind::Pid, Kind::Qualified, Kind::PublicSector];
        for (kind, refused) in kinds.into_iter().zip(refused) {
            let expected = refused.map_or(Ok(()), |one| Err(IssuerCertificateError::Role(one)));
            assert_eq!(certificate.check_role(kind), expected, "{name}: {kind:?}");
        }
        assert_eq!(certificate.check_role(Kind::NonQualified), Ok(()));
    }
}

#[test]
fn a_certificate_states_the_source_and_the_law_of_a_public_body() {
    let der = der(BODY);
    let certificate = IssuerCertificate::read(&header(BODY), &der).unwrap();
    let expected = PublicBody {
        country: "FR",
        source: "OU=Régistre",
        law: "https://law.test/1",
    };
    assert_eq!(certificate.public_body(), Some(expected));
}

#[test]
fn a_certificate_is_valid_from_its_first_second_to_its_last() {
    let der = der(SEAL);
    let certificate = IssuerCertificate::read(&header(SEAL), &der).unwrap();
    for (seconds, holds) in [
        (0, false),
        (1_767_225_599, false),
        (1_767_225_600, true),
        (1_835_481_599, true),
        (1_835_481_600, false),
    ] {
        let now = UnixTime::from_micros(seconds * 1_000_000);
        assert_eq!(certificate.is_valid_at(now), holds, "{seconds}");
    }
}
