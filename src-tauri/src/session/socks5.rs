// The dynamic-forward runtime now consumes this parser/encoder surface. A few
// inspection helpers are exercised only by tests, so keep the unused-surface
// lint off for those items (see SOCKS5 progress doc).
#![allow(dead_code)]

//! Private side-effect-free SOCKS5 protocol core (RFC 1928 subset).
//!
//! Scope & Guarantees
//! ------------------
//! - Implements the first private protocol slice: side-effect-free data parsers and
//!   encoders for SOCKS5 greeting negotiation and CONNECT requests.
//! - Restricted CONNECT / no-auth subset: does NOT implement BIND (0x02), UDP ASSOCIATE
//!   (0x03), or username/password/GSSAPI authentication.
//! - Pure standard library only: no tokio, russh, serde, sockets, IO, DNS, threads,
//!   clocks, or filesystem access.
//! - Parsers treat input slices as borrowed data. Trailing payload bytes beyond the
//!   frame are preserved untouched and never scanned, copied, or dropped.
//! - Reply encoding grants no authority and performs no IO. The runtime adapter must
//!   send success (0x00) ONLY AFTER verified SSH channel-open success.
//!
//! Reference: RFC 1928 (<https://www.rfc-editor.org/info/rfc1928>).

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str;

/// SOCKS protocol version 5.
pub(crate) const SOCKS_VERSION: u8 = 0x05;

/// SOCKS5 command codes (RFC 1928 Section 4).
pub(crate) const CMD_CONNECT: u8 = 0x01;
pub(crate) const CMD_BIND: u8 = 0x02;
pub(crate) const CMD_UDP_ASSOCIATE: u8 = 0x03;

/// SOCKS5 address type codes (RFC 1928 Section 5).
pub(crate) const ATYP_IPV4: u8 = 0x01;
pub(crate) const ATYP_DOMAIN: u8 = 0x03;
pub(crate) const ATYP_IPV6: u8 = 0x04;

/// SOCKS5 authentication method codes (RFC 1928 Section 3).
pub(crate) const METHOD_NO_AUTH: u8 = 0x00;
pub(crate) const METHOD_NO_ACCEPTABLE: u8 = 0xFF;

/// Minimum greeting header length: VER (1) + NMETHODS (1) = 2 bytes.
pub(crate) const MIN_GREETING_HEADER_LEN: usize = 2;

/// Maximum greeting length: VER (1) + NMETHODS (1) + 255 methods = 257 bytes.
pub(crate) const MAX_GREETING_LEN: usize = 257;

/// Minimum request header length to determine address type:
/// VER (1) + CMD (1) + RSV (1) + ATYP (1) = 4 bytes.
pub(crate) const MIN_REQUEST_HEADER_LEN: usize = 4;

/// Exact IPv4 CONNECT request length: 4 (header) + 4 (IPv4) + 2 (port) = 10 bytes.
pub(crate) const IPV4_REQUEST_LEN: usize = 10;

/// Exact IPv6 CONNECT request length: 4 (header) + 16 (IPv6) + 2 (port) = 22 bytes.
pub(crate) const IPV6_REQUEST_LEN: usize = 22;

/// Maximum domain name octet length (RFC 1928: 1-byte length prefix).
pub(crate) const MAX_DOMAIN_LEN: usize = 255;

/// Maximum CONNECT request length:
/// 4 (header) + 1 (len) + 255 (max domain) + 2 (port) = 262 bytes.
pub(crate) const MAX_REQUEST_LEN: usize = 262;

/// Typed SOCKS5 reply status codes (RFC 1928 Section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplyCode {
    Success = 0x00,
    GeneralFailure = 0x01,
    ConnectionRefused = 0x05,
    CommandNotSupported = 0x07,
    AddressTypeNotSupported = 0x08,
}

impl ReplyCode {
    /// Returns the literal wire byte representation of this reply code.
    #[inline]
    pub(crate) const fn to_wire(self) -> u8 {
        match self {
            ReplyCode::Success => 0x00,
            ReplyCode::GeneralFailure => 0x01,
            ReplyCode::ConnectionRefused => 0x05,
            ReplyCode::CommandNotSupported => 0x07,
            ReplyCode::AddressTypeNotSupported => 0x08,
        }
    }
}

/// Typed authentication method selection response (RFC 1928 Section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MethodSelection {
    /// No authentication required (0x00).
    NoAuth,
    /// No acceptable authentication methods offered (0xFF).
    NoAcceptable,
}

impl MethodSelection {
    /// Returns the 2-byte wire encoding: `[VER, METHOD]`.
    #[inline]
    pub(crate) const fn to_wire(self) -> [u8; 2] {
        match self {
            MethodSelection::NoAuth => [SOCKS_VERSION, METHOD_NO_AUTH],
            MethodSelection::NoAcceptable => [SOCKS_VERSION, METHOD_NO_ACCEPTABLE],
        }
    }
}

/// Encodes a method selection response (05 00 or 05 FF).
#[inline]
pub(crate) fn encode_method_selection(selection: MethodSelection) -> [u8; 2] {
    selection.to_wire()
}

/// Terminal protocol errors encountered while parsing SOCKS5 frames.
///
/// Malformed known fields immediately return a terminal error rather than
/// an endless `NeedMore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProtocolError {
    /// SOCKS version byte was not 0x05.
    InvalidVersion(u8),
    /// Client offered 0 authentication methods.
    EmptyMethods,
    /// Reserved byte was non-zero.
    InvalidReserved(u8),
    /// Command is unsupported (only CMD 0x01 CONNECT is supported).
    UnsupportedCommand(u8),
    /// Address type is unsupported (only IPv4 0x01, Domain 0x03, IPv6 0x04 supported).
    UnsupportedAddressType(u8),
    /// Domain name address declared length 0.
    EmptyHostname,
    /// Domain name address declared length exceeds 255 bytes.
    HostnameTooLong(usize),
    /// Invalid byte in domain name (outside ASCII letters, digits, dot, hyphen, underscore).
    InvalidHostnameByte(u8),
    /// Domain name bytes were not valid UTF-8.
    InvalidHostnameEncoding,
    /// Destination port 0 was requested (port 0 is rejected; 1..=65535 accepted).
    ZeroPort,
}

impl ProtocolError {
    /// Maps a protocol error to an appropriate RFC 1928 reply status code.
    #[inline]
    pub(crate) fn to_reply_code(&self) -> ReplyCode {
        match self {
            ProtocolError::UnsupportedCommand(_) => ReplyCode::CommandNotSupported,
            ProtocolError::UnsupportedAddressType(_) => ReplyCode::AddressTypeNotSupported,
            _ => ReplyCode::GeneralFailure,
        }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolError::InvalidVersion(v) => {
                write!(f, "invalid SOCKS version: expected 5, got {v}")
            }
            ProtocolError::EmptyMethods => {
                write!(f, "client offered zero authentication methods")
            }
            ProtocolError::InvalidReserved(rsv) => {
                write!(f, "invalid reserved byte: expected 0, got {rsv}")
            }
            ProtocolError::UnsupportedCommand(cmd) => {
                write!(f, "unsupported SOCKS command: {cmd}")
            }
            ProtocolError::UnsupportedAddressType(atyp) => {
                write!(f, "unsupported address type: {atyp}")
            }
            ProtocolError::EmptyHostname => {
                write!(f, "domain name address has length 0")
            }
            ProtocolError::HostnameTooLong(len) => {
                write!(f, "domain name address exceeds 255 bytes: {len}")
            }
            ProtocolError::InvalidHostnameByte(b) => {
                write!(f, "invalid byte in domain name: 0x{b:02X}")
            }
            ProtocolError::InvalidHostnameEncoding => {
                write!(f, "domain name is not valid UTF-8")
            }
            ProtocolError::ZeroPort => {
                write!(f, "destination port 0 is invalid")
            }
        }
    }
}

impl std::error::Error for ProtocolError {}

/// Typed outcome of parsing a borrowed slice for a SOCKS5 frame.
///
/// Distinguishes between:
/// - `Complete`: Full frame parsed. Contains parsed `data` and exact `consumed` byte count.
/// - `NeedMore`: Incomplete input. Provides a documented bounded `required_total` frame length
///   (not an ambiguous relative count).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParseOutcome<T> {
    Complete { data: T, consumed: usize },
    NeedMore { required_total: usize },
}

impl<T> ParseOutcome<T> {
    #[inline]
    pub(crate) fn is_complete(&self) -> bool {
        matches!(self, Self::Complete { .. })
    }

    #[inline]
    pub(crate) fn is_need_more(&self) -> bool {
        matches!(self, Self::NeedMore { .. })
    }

    #[inline]
    pub(crate) fn is_incomplete(&self) -> bool {
        matches!(self, Self::NeedMore { .. })
    }

    #[inline]
    pub(crate) fn required_total(&self) -> Option<usize> {
        match self {
            Self::NeedMore { required_total } => Some(*required_total),
            Self::Complete { .. } => None,
        }
    }
}

/// Parsed SOCKS5 client greeting frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClientGreeting {
    pub(crate) methods: Vec<u8>,
}

impl ClientGreeting {
    /// Returns true if NO AUTHENTICATION REQUIRED (0x00) was offered by client.
    #[inline]
    pub(crate) fn offers_no_auth(&self) -> bool {
        self.methods.contains(&METHOD_NO_AUTH)
    }

    /// Selects authentication method according to RFC 1928:
    /// Choose 0x00 (NoAuth) only if offered, otherwise 0xFF (NoAcceptable).
    #[inline]
    pub(crate) fn select_method(&self) -> MethodSelection {
        if self.offers_no_auth() {
            MethodSelection::NoAuth
        } else {
            MethodSelection::NoAcceptable
        }
    }
}

/// Address kind indicator for destination targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddressKind {
    IPv4,
    Domain,
    IPv6,
}

/// Typed destination target address parsed from a CONNECT request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TargetAddress {
    IPv4(Ipv4Addr),
    Domain(String),
    IPv6(Ipv6Addr),
}

impl TargetAddress {
    #[inline]
    pub(crate) fn address_kind(&self) -> AddressKind {
        match self {
            TargetAddress::IPv4(_) => AddressKind::IPv4,
            TargetAddress::Domain(_) => AddressKind::Domain,
            TargetAddress::IPv6(_) => AddressKind::IPv6,
        }
    }

    /// Returns the destination host string.
    ///
    /// - IPv4: formatted using standard IPv4 string representation (e.g. "127.0.0.1").
    /// - IPv6: canonical IPv6 string representation without enclosing brackets (e.g. "::1").
    /// - Domain: unresolved hostname string with original case preserved.
    pub(crate) fn host_str(&self) -> String {
        match self {
            TargetAddress::IPv4(ip) => ip.to_string(),
            TargetAddress::Domain(domain) => domain.clone(),
            TargetAddress::IPv6(ip) => ip.to_string(),
        }
    }
}

/// Parsed SOCKS5 CONNECT request frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConnectRequest {
    pub(crate) target: TargetAddress,
    pub(crate) port: u16,
}

impl ConnectRequest {
    #[inline]
    pub(crate) fn address_kind(&self) -> AddressKind {
        self.target.address_kind()
    }

    #[inline]
    pub(crate) fn host_str(&self) -> String {
        self.target.host_str()
    }

    #[inline]
    pub(crate) fn port(&self) -> u16 {
        self.port
    }
}

/// Returns true if a byte matches the explicit project hostname policy:
/// ASCII letters (`a-z`, `A-Z`), ASCII digits (`0-9`), dot (`.`), hyphen (`-`),
/// or underscore (`_`).
#[inline]
pub(crate) fn is_valid_hostname_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_'
}

/// Validates domain name bytes according to explicit project hostname policy.
///
/// Bounded 1..255 ASCII bytes using letters, digits, dot, hyphen, underscore.
/// Whitespace, control characters, NUL, non-ASCII, and other punctuation are rejected.
/// An embedded zero is strictly invalid and never treated as a terminator.
pub(crate) fn validate_hostname(bytes: &[u8]) -> Result<String, ProtocolError> {
    if bytes.is_empty() {
        return Err(ProtocolError::EmptyHostname);
    }
    if bytes.len() > MAX_DOMAIN_LEN {
        return Err(ProtocolError::HostnameTooLong(bytes.len()));
    }
    for &b in bytes {
        if !is_valid_hostname_byte(b) {
            return Err(ProtocolError::InvalidHostnameByte(b));
        }
    }
    match str::from_utf8(bytes) {
        Ok(s) => Ok(s.to_string()),
        Err(_) => Err(ProtocolError::InvalidHostnameEncoding),
    }
}

/// Parses a client greeting frame from borrowed input.
///
/// Wire format (RFC 1928 Section 3):
/// `+----+----------+----------+`
/// `|VER | NMETHODS | METHODS  |`
/// `+----+----------+----------+`
/// `| 1  |    1     | 1 to 255 |`
/// `+----+----------+----------+`
///
/// - Returns `Ok(ParseOutcome::NeedMore { required_total })` if input is incomplete.
/// - Returns `Ok(ParseOutcome::Complete { data, consumed })` if full frame is parsed.
/// - Returns `Err(ProtocolError)` if version is not 5 or method count is 0.
pub(crate) fn parse_client_greeting(
    input: &[u8],
) -> Result<ParseOutcome<ClientGreeting>, ProtocolError> {
    if input.is_empty() {
        return Ok(ParseOutcome::NeedMore {
            required_total: MIN_GREETING_HEADER_LEN,
        });
    }

    if input[0] != SOCKS_VERSION {
        return Err(ProtocolError::InvalidVersion(input[0]));
    }

    if input.len() < MIN_GREETING_HEADER_LEN {
        return Ok(ParseOutcome::NeedMore {
            required_total: MIN_GREETING_HEADER_LEN,
        });
    }

    let nmethods = input[1] as usize;
    if nmethods == 0 {
        return Err(ProtocolError::EmptyMethods);
    }

    let required_total = MIN_GREETING_HEADER_LEN + nmethods;
    if input.len() < required_total {
        return Ok(ParseOutcome::NeedMore { required_total });
    }

    let methods = input[MIN_GREETING_HEADER_LEN..required_total].to_vec();
    Ok(ParseOutcome::Complete {
        data: ClientGreeting { methods },
        consumed: required_total,
    })
}

/// Parses a SOCKS5 CONNECT request frame from borrowed input.
///
/// Wire format (RFC 1928 Section 4):
/// `+----+-----+-------+------+----------+----------+`
/// `|VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |`
/// `+----+-----+-------+------+----------+----------+`
/// `| 1  |  1  | X'00' |  1   | Variable |    2     |`
/// `+----+-----+-------+------+----------+----------+`
///
/// - Returns `Ok(ParseOutcome::NeedMore { required_total })` for any strict prefix
///   of a valid frame.
/// - Returns `Ok(ParseOutcome::Complete { data, consumed })` with exact consumed bytes
///   upon full frame.
/// - Known invalid fields (version != 5, CMD not CONNECT, RSV != 0, unknown ATYP,
///   empty/invalid hostname, zero port) return terminal `ProtocolError` immediately
///   rather than endless `NeedMore`.
/// - Trailing bytes after the frame are NOT scanned or discarded; they remain intact
///   for pipelined payload.
pub(crate) fn parse_connect_request(
    input: &[u8],
) -> Result<ParseOutcome<ConnectRequest>, ProtocolError> {
    if input.is_empty() {
        return Ok(ParseOutcome::NeedMore {
            required_total: MIN_REQUEST_HEADER_LEN,
        });
    }

    if input[0] != SOCKS_VERSION {
        return Err(ProtocolError::InvalidVersion(input[0]));
    }

    if input.len() >= 2 {
        let cmd = input[1];
        if cmd != CMD_CONNECT {
            return Err(ProtocolError::UnsupportedCommand(cmd));
        }
    }

    if input.len() >= 3 {
        let rsv = input[2];
        if rsv != 0x00 {
            return Err(ProtocolError::InvalidReserved(rsv));
        }
    }

    if input.len() < MIN_REQUEST_HEADER_LEN {
        return Ok(ParseOutcome::NeedMore {
            required_total: MIN_REQUEST_HEADER_LEN,
        });
    }

    let atyp = input[3];
    match atyp {
        ATYP_IPV4 => {
            if input.len() < IPV4_REQUEST_LEN {
                return Ok(ParseOutcome::NeedMore {
                    required_total: IPV4_REQUEST_LEN,
                });
            }
            let ip = Ipv4Addr::new(input[4], input[5], input[6], input[7]);
            let port = u16::from_be_bytes([input[8], input[9]]);
            if port == 0 {
                return Err(ProtocolError::ZeroPort);
            }
            Ok(ParseOutcome::Complete {
                data: ConnectRequest {
                    target: TargetAddress::IPv4(ip),
                    port,
                },
                consumed: IPV4_REQUEST_LEN,
            })
        }
        ATYP_IPV6 => {
            if input.len() < IPV6_REQUEST_LEN {
                return Ok(ParseOutcome::NeedMore {
                    required_total: IPV6_REQUEST_LEN,
                });
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&input[4..20]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([input[20], input[21]]);
            if port == 0 {
                return Err(ProtocolError::ZeroPort);
            }
            Ok(ParseOutcome::Complete {
                data: ConnectRequest {
                    target: TargetAddress::IPv6(ip),
                    port,
                },
                consumed: IPV6_REQUEST_LEN,
            })
        }
        ATYP_DOMAIN => {
            if input.len() < 5 {
                return Ok(ParseOutcome::NeedMore { required_total: 5 });
            }
            let domain_len = input[4] as usize;
            if domain_len == 0 {
                return Err(ProtocolError::EmptyHostname);
            }

            // Immediately reject any known invalid domain bytes present in partial input
            let available_domain_end = input.len().min(5 + domain_len);
            for &b in &input[5..available_domain_end] {
                if !is_valid_hostname_byte(b) {
                    return Err(ProtocolError::InvalidHostnameByte(b));
                }
            }

            let required_total = 4 + 1 + domain_len + 2;
            if input.len() < required_total {
                return Ok(ParseOutcome::NeedMore { required_total });
            }

            let domain_bytes = &input[5..5 + domain_len];
            let hostname = validate_hostname(domain_bytes)?;

            let port_offset = 5 + domain_len;
            let port = u16::from_be_bytes([input[port_offset], input[port_offset + 1]]);
            if port == 0 {
                return Err(ProtocolError::ZeroPort);
            }

            Ok(ParseOutcome::Complete {
                data: ConnectRequest {
                    target: TargetAddress::Domain(hostname),
                    port,
                },
                consumed: required_total,
            })
        }
        _ => Err(ProtocolError::UnsupportedAddressType(atyp)),
    }
}

/// Encodes a bounded SOCKS5 CONNECT response frame for a trusted reply code and bound `SocketAddr`.
///
/// Wire format (RFC 1928 Section 6):
/// `+----+-----+-------+------+----------+----------+`
/// `|VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |`
/// `+----+-----+-------+------+----------+----------+`
/// `| 1  |  1  | X'00' |  1   | Variable |    2     |`
/// `+----+-----+-------+------+----------+----------+`
///
/// - For IPv4 bound address: exactly 10 bytes.
/// - For IPv6 bound address: exactly 22 bytes.
///
/// NOTE: This function is side-effect-free and grants no authority. The actual runtime
/// adapter must send `ReplyCode::Success` ONLY AFTER verified SSH channel-open success,
/// never immediately upon parsing the request.
pub(crate) fn encode_connect_response(code: ReplyCode, bound_addr: SocketAddr) -> Vec<u8> {
    let capacity = match bound_addr {
        SocketAddr::V4(_) => IPV4_REQUEST_LEN,
        SocketAddr::V6(_) => IPV6_REQUEST_LEN,
    };
    let mut out = Vec::with_capacity(capacity);
    out.push(SOCKS_VERSION);
    out.push(code.to_wire());
    out.push(0x00); // RSV
    match bound_addr {
        SocketAddr::V4(v4) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_greeting_offered_no_auth_positions() {
        // Single method 0x00
        let single = [0x05, 0x01, 0x00];
        let outcome = parse_client_greeting(&single).expect("greeting should parse");
        assert_eq!(
            outcome,
            ParseOutcome::Complete {
                data: ClientGreeting {
                    methods: vec![0x00],
                },
                consumed: 3,
            }
        );
        if let ParseOutcome::Complete { data, .. } = outcome {
            assert!(data.offers_no_auth());
            assert_eq!(data.select_method(), MethodSelection::NoAuth);
        }

        // Offered at first position: [0x00, 0x02]
        let first = [0x05, 0x02, 0x00, 0x02];
        let outcome = parse_client_greeting(&first).expect("greeting should parse");
        if let ParseOutcome::Complete { data, consumed } = outcome {
            assert_eq!(consumed, 4);
            assert!(data.offers_no_auth());
            assert_eq!(data.select_method(), MethodSelection::NoAuth);
        } else {
            panic!("expected complete outcome");
        }

        // Offered at last position: [0x01, 0x02, 0x00]
        let last = [0x05, 0x03, 0x01, 0x02, 0x00];
        let outcome = parse_client_greeting(&last).expect("greeting should parse");
        if let ParseOutcome::Complete { data, consumed } = outcome {
            assert_eq!(consumed, 5);
            assert!(data.offers_no_auth());
            assert_eq!(data.select_method(), MethodSelection::NoAuth);
        } else {
            panic!("expected complete outcome");
        }

        // Offered at middle position: [0x02, 0x00, 0x01]
        let mid = [0x05, 0x03, 0x02, 0x00, 0x01];
        let outcome = parse_client_greeting(&mid).expect("greeting should parse");
        if let ParseOutcome::Complete { data, consumed } = outcome {
            assert_eq!(consumed, 5);
            assert!(data.offers_no_auth());
            assert_eq!(data.select_method(), MethodSelection::NoAuth);
        } else {
            panic!("expected complete outcome");
        }
    }

    #[test]
    fn test_greeting_unsupported_methods() {
        let cases: &[&[u8]] = &[
            &[0x05, 0x01, 0x02],             // Username/password only
            &[0x05, 0x02, 0x01, 0x02],       // GSSAPI + Username/password
            &[0x05, 0x03, 0x03, 0x80, 0xFE], // Private/unassigned methods
            &[0x05, 0x01, 0xFF],             // Explicit NO ACCEPTABLE METHODS token
        ];

        for &frame in cases {
            let outcome = parse_client_greeting(frame).expect("should parse valid greeting frame");
            match outcome {
                ParseOutcome::Complete { data, consumed } => {
                    assert_eq!(consumed, frame.len());
                    assert!(!data.offers_no_auth());
                    assert_eq!(data.select_method(), MethodSelection::NoAcceptable);
                    assert_eq!(encode_method_selection(data.select_method()), [0x05, 0xFF]);
                }
                _ => panic!("expected complete frame for {frame:?}"),
            }
        }
    }

    #[test]
    fn test_greeting_zero_methods_and_bad_version() {
        // Zero method count rejected
        let zero_methods = [0x05, 0x00];
        let err = parse_client_greeting(&zero_methods).unwrap_err();
        assert_eq!(err, ProtocolError::EmptyMethods);

        // Invalid versions
        let bad_versions = [
            ([0x04, 0x01, 0x00], 0x04),
            ([0x06, 0x01, 0x00], 0x06),
            ([0x00, 0x01, 0x00], 0x00),
            ([0xFF, 0x01, 0x00], 0xFF),
        ];
        for (frame, ver) in bad_versions {
            let err = parse_client_greeting(&frame).unwrap_err();
            assert_eq!(err, ProtocolError::InvalidVersion(ver));
        }
    }

    #[test]
    fn test_greeting_255_methods_boundary() {
        let mut frame = Vec::with_capacity(257);
        frame.push(0x05); // VER
        frame.push(0xFF); // NMETHODS = 255
        for i in 0..254 {
            frame.push((i % 250 + 1) as u8); // 1..=250 (no 0x00)
        }
        frame.push(0x00); // 255th method is 0x00 (NoAuth)

        assert_eq!(frame.len(), 257);

        // 256 bytes (1 byte short) -> NeedMore(257)
        let partial = &frame[..256];
        let outcome = parse_client_greeting(partial).expect("partial frame should not error");
        assert_eq!(
            outcome,
            ParseOutcome::NeedMore {
                required_total: 257
            }
        );

        // Full 257 bytes -> Complete
        let full = parse_client_greeting(&frame).expect("full 257-byte greeting should parse");
        match full {
            ParseOutcome::Complete { data, consumed } => {
                assert_eq!(consumed, 257);
                assert_eq!(data.methods.len(), 255);
                assert!(data.offers_no_auth());
                assert_eq!(data.select_method(), MethodSelection::NoAuth);
            }
            _ => panic!("expected complete outcome for 257-byte greeting"),
        }

        // Full 257 bytes without 0x00 -> NoAcceptable
        frame[256] = 0x02;
        let full_no_auth =
            parse_client_greeting(&frame).expect("full greeting without 0x00 should parse");
        if let ParseOutcome::Complete { data, .. } = full_no_auth {
            assert!(!data.offers_no_auth());
            assert_eq!(data.select_method(), MethodSelection::NoAcceptable);
        } else {
            panic!("expected complete outcome");
        }
    }

    #[test]
    fn test_connect_ipv4_exact_host_and_port() {
        let frame = [
            0x05, 0x01, 0x00, 0x01, // VER, CMD (CONNECT), RSV, ATYP (IPv4)
            192, 168, 1, 10, // 192.168.1.10
            0x00, 0x50, // Port 80
        ];
        let outcome = parse_connect_request(&frame).expect("valid IPv4 request should parse");
        assert_eq!(
            outcome,
            ParseOutcome::Complete {
                data: ConnectRequest {
                    target: TargetAddress::IPv4(Ipv4Addr::new(192, 168, 1, 10)),
                    port: 80,
                },
                consumed: 10,
            }
        );
        if let ParseOutcome::Complete { data, .. } = outcome {
            assert_eq!(data.address_kind(), AddressKind::IPv4);
            assert_eq!(data.host_str(), "192.168.1.10");
            assert_eq!(data.port(), 80);
        }
    }

    #[test]
    fn test_connect_ipv6_exact_host_and_port() {
        let frame = [
            0x05, 0x01, 0x00, 0x04, // VER, CMD, RSV, ATYP (IPv6)
            0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, // 2001:db8::1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0xBB, // Port 443
        ];
        let outcome = parse_connect_request(&frame).expect("valid IPv6 request should parse");
        assert_eq!(
            outcome,
            ParseOutcome::Complete {
                data: ConnectRequest {
                    target: TargetAddress::IPv6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                    port: 443,
                },
                consumed: 22,
            }
        );
        if let ParseOutcome::Complete { data, .. } = outcome {
            assert_eq!(data.address_kind(), AddressKind::IPv6);
            let host = data.host_str();
            assert_eq!(host, "2001:db8::1");
            // Canonical IPv6 host must not contain brackets
            assert!(!host.contains('['));
            assert!(!host.contains(']'));
            assert_eq!(data.port(), 443);
        }
    }

    #[test]
    fn test_connect_domain_exact_host_and_port() {
        let domain = b"api.internal.service";
        let mut frame = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        frame.extend_from_slice(domain);
        frame.extend_from_slice(&[0x1F, 0x90]); // Port 8080

        let expected_len = 4 + 1 + domain.len() + 2;
        let outcome = parse_connect_request(&frame).expect("valid domain request should parse");
        assert_eq!(
            outcome,
            ParseOutcome::Complete {
                data: ConnectRequest {
                    target: TargetAddress::Domain("api.internal.service".to_string()),
                    port: 8080,
                },
                consumed: expected_len,
            }
        );
        if let ParseOutcome::Complete { data, .. } = outcome {
            assert_eq!(data.address_kind(), AddressKind::Domain);
            assert_eq!(data.host_str(), "api.internal.service");
            assert_eq!(data.port(), 8080);
        }
    }

    #[test]
    fn test_connect_domain_mixed_case_unresolved_preserved() {
        let domain = b"My-Db_Host.LocalDomain.Internal";
        let mut frame = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        frame.extend_from_slice(domain);
        frame.extend_from_slice(&[0x00, 0x16]); // Port 22

        let outcome =
            parse_connect_request(&frame).expect("mixed case domain request should parse");
        if let ParseOutcome::Complete { data, .. } = outcome {
            assert_eq!(data.host_str(), "My-Db_Host.LocalDomain.Internal");
            assert_eq!(data.port(), 22);
            assert_eq!(
                data.target,
                TargetAddress::Domain("My-Db_Host.LocalDomain.Internal".to_string())
            );
        } else {
            panic!("expected complete outcome");
        }
    }

    #[test]
    fn test_connect_port_boundaries_and_zero_rejection() {
        // Port 1 (accepted)
        let frame_port_1 = [0x05, 0x01, 0x00, 0x01, 10, 0, 0, 1, 0x00, 0x01];
        let outcome = parse_connect_request(&frame_port_1).expect("port 1 should be accepted");
        if let ParseOutcome::Complete { data, .. } = outcome {
            assert_eq!(data.port(), 1);
        } else {
            panic!("expected complete outcome");
        }

        // Port 65535 (accepted)
        let frame_port_max = [0x05, 0x01, 0x00, 0x01, 10, 0, 0, 1, 0xFF, 0xFF];
        let outcome =
            parse_connect_request(&frame_port_max).expect("port 65535 should be accepted");
        if let ParseOutcome::Complete { data, .. } = outcome {
            assert_eq!(data.port(), 65535);
        } else {
            panic!("expected complete outcome");
        }

        // Port 0 rejected on IPv4
        let frame_ipv4_zero = [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00];
        let err = parse_connect_request(&frame_ipv4_zero).unwrap_err();
        assert_eq!(err, ProtocolError::ZeroPort);

        // Port 0 rejected on IPv6
        let mut frame_ipv6_zero = vec![0x05, 0x01, 0x00, 0x04];
        frame_ipv6_zero.extend_from_slice(&[0u8; 16]);
        frame_ipv6_zero.extend_from_slice(&[0x00, 0x00]);
        let err = parse_connect_request(&frame_ipv6_zero).unwrap_err();
        assert_eq!(err, ProtocolError::ZeroPort);

        // Port 0 rejected on Domain
        let frame_domain_zero = [
            0x05, 0x01, 0x00, 0x03, 0x04, b't', b'e', b's', b't', 0x00, 0x00,
        ];
        let err = parse_connect_request(&frame_domain_zero).unwrap_err();
        assert_eq!(err, ProtocolError::ZeroPort);
    }

    #[test]
    fn test_connect_header_invalid_known_fields() {
        // Bad VER (4)
        let bad_ver = [0x04, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50];
        assert_eq!(
            parse_connect_request(&bad_ver).unwrap_err(),
            ProtocolError::InvalidVersion(0x04)
        );

        // BIND command (0x02)
        let bind_cmd = [0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50];
        assert_eq!(
            parse_connect_request(&bind_cmd).unwrap_err(),
            ProtocolError::UnsupportedCommand(CMD_BIND)
        );

        // UDP ASSOCIATE command (0x03)
        let udp_cmd = [0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50];
        assert_eq!(
            parse_connect_request(&udp_cmd).unwrap_err(),
            ProtocolError::UnsupportedCommand(CMD_UDP_ASSOCIATE)
        );

        // Unknown command (0x09)
        let unk_cmd = [0x05, 0x09, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50];
        assert_eq!(
            parse_connect_request(&unk_cmd).unwrap_err(),
            ProtocolError::UnsupportedCommand(0x09)
        );

        // Non-zero RSV (0x01)
        let bad_rsv = [0x05, 0x01, 0x01, 0x01, 127, 0, 0, 1, 0x00, 0x50];
        assert_eq!(
            parse_connect_request(&bad_rsv).unwrap_err(),
            ProtocolError::InvalidReserved(0x01)
        );

        // Unknown ATYP (0x02, 0x08, 0xFF)
        for &atyp in &[0x02, 0x08, 0xFF] {
            let bad_atyp = [0x05, 0x01, 0x00, atyp, 127, 0, 0, 1, 0x00, 0x50];
            assert_eq!(
                parse_connect_request(&bad_atyp).unwrap_err(),
                ProtocolError::UnsupportedAddressType(atyp)
            );
        }
    }

    #[test]
    fn test_domain_length_boundaries_0_and_255() {
        // Domain length 0 rejected immediately
        let frame_zero = [0x05, 0x01, 0x00, 0x03, 0x00, 0x00, 0x50];
        assert_eq!(
            parse_connect_request(&frame_zero).unwrap_err(),
            ProtocolError::EmptyHostname
        );

        // Domain length 255 (valid boundary)
        let name_255 = [b'a'; 255];
        let mut frame_255 = Vec::with_capacity(262);
        frame_255.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, 0xFF]);
        frame_255.extend_from_slice(&name_255);
        frame_255.extend_from_slice(&[0x00, 0x50]); // Port 80
        assert_eq!(frame_255.len(), 262);

        // 261 bytes (1 short) -> NeedMore(262)
        let outcome = parse_connect_request(&frame_255[..261]).expect("should not error");
        assert_eq!(
            outcome,
            ParseOutcome::NeedMore {
                required_total: 262
            }
        );

        // Full 262 bytes -> Complete
        let outcome = parse_connect_request(&frame_255).expect("should parse 255-char domain");
        match outcome {
            ParseOutcome::Complete { data, consumed } => {
                assert_eq!(consumed, 262);
                assert_eq!(data.host_str().len(), 255);
                assert_eq!(data.port(), 80);
            }
            _ => panic!("expected complete outcome for 255-char domain"),
        }
    }

    #[test]
    fn test_domain_invalid_byte_classes() {
        let invalid_cases: &[(&[u8], u8)] = &[
            (b"foo\0bar", 0x00),     // Embedded NUL
            (b"foo bar", b' '),      // Space
            (b"foo\tbar", b'\t'),    // Tab
            (b"foo\nbar", b'\n'),    // Newline
            (b"user@host", b'@'),    // At sign
            (b"host:80", b':'),      // Colon
            (b"host/path", b'/'),    // Slash
            (b"[host]", b'['),       // Bracket
            (b"host?query", b'?'),   // Question mark
            (b"host#frag", b'#'),    // Hash
            (b"host\x80corp", 0x80), // Non-ASCII
            (b"host\xFFcorp", 0xFF), // Non-ASCII
        ];

        for &(name, invalid_byte) in invalid_cases {
            let mut frame = vec![0x05, 0x01, 0x00, 0x03, name.len() as u8];
            frame.extend_from_slice(name);
            frame.extend_from_slice(&[0x00, 0x50]);

            let err = parse_connect_request(&frame).unwrap_err();
            assert_eq!(
                err,
                ProtocolError::InvalidHostnameByte(invalid_byte),
                "expected invalid byte 0x{invalid_byte:02X} for {name:?}"
            );
        }

        // Permitted characters test: alphanumeric, dot, hyphen, underscore
        let valid_name = b"host-01_a.b.c-domain_99";
        let mut valid_frame = vec![0x05, 0x01, 0x00, 0x03, valid_name.len() as u8];
        valid_frame.extend_from_slice(valid_name);
        valid_frame.extend_from_slice(&[0x00, 0x50]);
        let outcome = parse_connect_request(&valid_frame).expect("valid name should parse");
        if let ParseOutcome::Complete { data, .. } = outcome {
            assert_eq!(data.host_str(), "host-01_a.b.c-domain_99");
        } else {
            panic!("expected complete outcome");
        }

        // IDNA A-label encoded domain (ASCII alphanumeric + hyphens)
        let idna_name = b"xn--nxasmm1c.example.com";
        let mut idna_frame = vec![0x05, 0x01, 0x00, 0x03, idna_name.len() as u8];
        idna_frame.extend_from_slice(idna_name);
        idna_frame.extend_from_slice(&[0x01, 0xBB]);
        let outcome = parse_connect_request(&idna_frame).expect("IDNA A-label should parse");
        if let ParseOutcome::Complete { data, .. } = outcome {
            assert_eq!(data.host_str(), "xn--nxasmm1c.example.com");
            assert_eq!(data.port(), 443);
        } else {
            panic!("expected complete outcome");
        }
    }

    #[test]
    fn test_domain_partial_frame_rejects_invalid_byte_immediately() {
        // Table of malformed bytes covering NUL, control, non-ASCII, and invalid punctuation.
        // Declared domain length is 5 (total frame requires 4 + 1 + 5 + 2 = 12 bytes),
        // but only 7 bytes are supplied. Malformed bytes must trigger an immediate
        // terminal InvalidHostnameByte error without waiting for remaining domain or port bytes.
        let bad_bytes: &[u8] = &[
            0x00, // NUL
            0x1F, // Control
            b' ', // Space
            b'@', // Punctuation
            b':', // Colon
            b'/', // Slash
            0x80, // Non-ASCII
            0xFF, // Non-ASCII
        ];

        for &bad in bad_bytes {
            let incomplete_frame = [0x05, 0x01, 0x00, 0x03, 0x05, b'a', bad];
            let err = parse_connect_request(&incomplete_frame).unwrap_err();
            assert_eq!(err, ProtocolError::InvalidHostnameByte(bad));
        }

        // Positive control: valid partial bytes return NeedMore rather than an error
        let valid_partial = [0x05, 0x01, 0x00, 0x03, 0x05, b'a', b'b'];
        let outcome = parse_connect_request(&valid_partial).expect("valid partial prefix");
        assert_eq!(outcome, ParseOutcome::NeedMore { required_total: 12 });
    }

    #[test]
    fn test_strict_prefixes_yield_bounded_need_more_no_panic() {
        // Greeting prefix test
        let valid_greeting = [0x05, 0x02, 0x00, 0x02];
        for i in 0..valid_greeting.len() {
            let prefix = &valid_greeting[..i];
            let outcome = parse_client_greeting(prefix).expect("prefix must not error");
            match outcome {
                ParseOutcome::NeedMore { required_total } => {
                    assert!(required_total > prefix.len());
                    assert!(required_total <= MAX_GREETING_LEN);
                }
                _ => panic!("prefix of len {i} should be NeedMore"),
            }
        }

        // IPv4 CONNECT request prefixes
        let valid_ipv4 = [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1F, 0x90];
        for i in 0..valid_ipv4.len() {
            let prefix = &valid_ipv4[..i];
            let outcome = parse_connect_request(prefix).expect("prefix must not error");
            match outcome {
                ParseOutcome::NeedMore { required_total } => {
                    assert!(required_total > prefix.len());
                    assert!(required_total <= MAX_REQUEST_LEN);
                }
                _ => panic!("IPv4 prefix of len {i} should be NeedMore"),
            }
        }

        // IPv6 CONNECT request prefixes
        let mut valid_ipv6 = vec![0x05, 0x01, 0x00, 0x04];
        valid_ipv6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        valid_ipv6.extend_from_slice(&[0u8; 11]);
        valid_ipv6.push(0x01);
        valid_ipv6.extend_from_slice(&[0x00, 0x50]);
        for i in 0..valid_ipv6.len() {
            let prefix = &valid_ipv6[..i];
            let outcome = parse_connect_request(prefix).expect("prefix must not error");
            match outcome {
                ParseOutcome::NeedMore { required_total } => {
                    assert!(required_total > prefix.len());
                    assert!(required_total <= MAX_REQUEST_LEN);
                }
                _ => panic!("IPv6 prefix of len {i} should be NeedMore"),
            }
        }

        // Domain CONNECT request prefixes
        let domain = b"gateway.corp";
        let mut valid_domain = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        valid_domain.extend_from_slice(domain);
        valid_domain.extend_from_slice(&[0x01, 0xBB]);
        for i in 0..valid_domain.len() {
            let prefix = &valid_domain[..i];
            let outcome = parse_connect_request(prefix).expect("prefix must not error");
            match outcome {
                ParseOutcome::NeedMore { required_total } => {
                    assert!(required_total > prefix.len());
                    assert!(required_total <= MAX_REQUEST_LEN);
                }
                _ => panic!("Domain prefix of len {i} should be NeedMore"),
            }
        }
    }

    #[test]
    fn test_pipelined_payload_leaves_suffix_exact() {
        // Greeting followed immediately by CONNECT request
        let greeting_part = [0x05, 0x01, 0x00];
        let connect_part = [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50];

        let mut combined = Vec::new();
        combined.extend_from_slice(&greeting_part);
        combined.extend_from_slice(&connect_part);

        let g_outcome = parse_client_greeting(&combined).expect("greeting should parse");
        match g_outcome {
            ParseOutcome::Complete { consumed, .. } => {
                assert_eq!(consumed, 3);
                let remaining = &combined[consumed..];
                assert_eq!(remaining, &connect_part);

                let c_outcome = parse_connect_request(remaining).expect("connect should parse");
                match c_outcome {
                    ParseOutcome::Complete {
                        data,
                        consumed: c_consumed,
                    } => {
                        assert_eq!(c_consumed, 10);
                        assert_eq!(data.port(), 80);
                        assert_eq!(remaining[c_consumed..].len(), 0);
                    }
                    _ => panic!("expected complete connect outcome"),
                }
            }
            _ => panic!("expected complete greeting outcome"),
        }

        // CONNECT request followed by 1024 bytes of arbitrary pipelined application payload
        let payload = vec![0xAB; 1024];
        let mut request_and_payload = Vec::new();
        request_and_payload.extend_from_slice(&connect_part);
        request_and_payload.extend_from_slice(&payload);

        let outcome = parse_connect_request(&request_and_payload).expect("request should parse");
        match outcome {
            ParseOutcome::Complete { consumed, data } => {
                assert_eq!(consumed, 10);
                assert_eq!(data.port(), 80);
                assert_eq!(&request_and_payload[consumed..], payload.as_slice());
            }
            _ => panic!("expected complete outcome without consuming pipelined payload"),
        }
    }

    #[test]
    fn test_method_selection_reply_literal_bytes() {
        assert_eq!(
            encode_method_selection(MethodSelection::NoAuth),
            [0x05, 0x00]
        );
        assert_eq!(
            encode_method_selection(MethodSelection::NoAcceptable),
            [0x05, 0xFF]
        );
    }

    #[test]
    fn test_connect_response_ipv4_literal_bytes() {
        let addr = SocketAddr::V4(std::net::SocketAddrV4::new(
            Ipv4Addr::new(127, 0, 0, 1),
            1080,
        ));

        // Success (0x00)
        let resp = encode_connect_response(ReplyCode::Success, addr);
        assert_eq!(resp, vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38]);

        // General failure (0x01) with 0.0.0.0:0
        let zero_addr = SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::new(0, 0, 0, 0), 0));
        let resp = encode_connect_response(ReplyCode::GeneralFailure, zero_addr);
        assert_eq!(resp, vec![0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x00]);

        // Connection refused (0x05)
        let remote_addr = SocketAddr::V4(std::net::SocketAddrV4::new(
            Ipv4Addr::new(192, 168, 1, 1),
            80,
        ));
        let resp = encode_connect_response(ReplyCode::ConnectionRefused, remote_addr);
        assert_eq!(
            resp,
            vec![0x05, 0x05, 0x00, 0x01, 192, 168, 1, 1, 0x00, 0x50]
        );

        // Command not supported (0x07)
        let resp = encode_connect_response(ReplyCode::CommandNotSupported, remote_addr);
        assert_eq!(
            resp,
            vec![0x05, 0x07, 0x00, 0x01, 192, 168, 1, 1, 0x00, 0x50]
        );

        // Address type not supported (0x08)
        let resp = encode_connect_response(ReplyCode::AddressTypeNotSupported, remote_addr);
        assert_eq!(
            resp,
            vec![0x05, 0x08, 0x00, 0x01, 192, 168, 1, 1, 0x00, 0x50]
        );
    }

    #[test]
    fn test_connect_response_ipv6_literal_bytes() {
        let addr = SocketAddr::V6(std::net::SocketAddrV6::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1),
            1080,
            0,
            0,
        ));

        // Success (0x00) with [::1]:1080
        let resp = encode_connect_response(ReplyCode::Success, addr);
        let expected = vec![
            0x05, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04, 0x38,
        ];
        assert_eq!(resp, expected);

        // General failure with [2001:db8::1]:443
        let addr_ext = SocketAddr::V6(std::net::SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
            443,
            0,
            0,
        ));
        let resp_ext = encode_connect_response(ReplyCode::GeneralFailure, addr_ext);
        let expected_ext = vec![
            0x05, 0x01, 0x00, 0x04, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0xBB,
        ];
        assert_eq!(resp_ext, expected_ext);
    }

    #[test]
    fn test_protocol_error_to_reply_code() {
        assert_eq!(
            ProtocolError::UnsupportedCommand(CMD_BIND).to_reply_code(),
            ReplyCode::CommandNotSupported
        );
        assert_eq!(
            ProtocolError::UnsupportedAddressType(0x08).to_reply_code(),
            ReplyCode::AddressTypeNotSupported
        );
        assert_eq!(
            ProtocolError::InvalidVersion(4).to_reply_code(),
            ReplyCode::GeneralFailure
        );
        assert_eq!(
            ProtocolError::EmptyMethods.to_reply_code(),
            ReplyCode::GeneralFailure
        );
        assert_eq!(
            ProtocolError::InvalidReserved(1).to_reply_code(),
            ReplyCode::GeneralFailure
        );
        assert_eq!(
            ProtocolError::ZeroPort.to_reply_code(),
            ReplyCode::GeneralFailure
        );
        assert_eq!(
            ProtocolError::EmptyHostname.to_reply_code(),
            ReplyCode::GeneralFailure
        );
    }

    #[test]
    fn test_private_network_ips_not_rejected() {
        // Private network IPs (127.0.0.1, 10.0.0.1, 172.16.0.1, 192.168.1.1)
        // must be accepted without DNS resolution or local rejection.
        let private_ips = [
            [127, 0, 0, 1],
            [10, 0, 0, 1],
            [172, 16, 0, 1],
            [192, 168, 1, 1],
        ];

        for octets in private_ips {
            let frame = [
                0x05, 0x01, 0x00, 0x01, octets[0], octets[1], octets[2], octets[3], 0x1F, 0x90,
            ];
            let outcome =
                parse_connect_request(&frame).expect("private IP target should be accepted");
            if let ParseOutcome::Complete { data, consumed } = outcome {
                assert_eq!(consumed, 10);
                assert_eq!(
                    data.target,
                    TargetAddress::IPv4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
                );
            } else {
                panic!("expected complete frame for private IP");
            }
        }
    }
}
