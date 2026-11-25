//! Direct RDP viewer transport.
//!
//! Scope and threat model: `docs/security/rdp-threat-design.md`.
//!
//! The session is deliberately narrow: one direct TCP connection, mandatory NLA
//! over a pinned TLS certificate, keyboard/mouse input, and RGBA damage frames.
//! No clipboard, audio, drive, printer, or dynamic channel is attached.

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironrdp_async::{
    connect_begin, connect_finalize, mark_as_upgraded, AsyncNetworkClient, FramedWrite,
};
use ironrdp_connector::sspi::generator::NetworkRequest;
use ironrdp_connector::{
    ClientConnector, Config as ConnectorConfig, ConnectionResult, Credentials, DesktopSize,
    ServerName,
};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{
    Database, MouseButton as InputMouseButton, Operation, Scancode, WheelRotations,
};
use ironrdp_pdu::geometry::InclusiveRectangle;
use ironrdp_pdu::rdp::client_info::PerformanceFlags;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageOutput};
use ironrdp_tokio::TokioFramed;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::session::pty::{TerminalEventSink, TerminalLifecycleState, TerminalStateEvent};
use crate::session::rdp_cert::{
    ObservedRdpCertificate, RdpCertificateStore, RdpCertificateVerification,
};

pub const RDP_DEFAULT_PORT: u16 = 3389;
pub const RDP_MIN_DESKTOP_WIDTH: u16 = 800;
pub const RDP_MIN_DESKTOP_HEIGHT: u16 = 600;
pub const RDP_MAX_DESKTOP_WIDTH: u16 = 1920;
pub const RDP_MAX_DESKTOP_HEIGHT: u16 = 1200;
pub const RDP_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// SHA-256 pin marker used by the shared host-key challenge flow.
pub const RDP_CERTIFICATE_KEY_TYPE: &str = "x509-sha256";
pub const RDP_FRAME_HEADER_LEN: usize = 20;
/// Upper bound for one encoded frame: the largest desktop in RGBA plus header.
pub const RDP_MAX_FRAME_BYTES: usize =
    RDP_FRAME_HEADER_LEN + (RDP_MAX_DESKTOP_WIDTH as usize) * (RDP_MAX_DESKTOP_HEIGHT as usize) * 4;
const MAX_INPUT_EVENTS_PER_BATCH: usize = 128;
const MAX_DAMAGE_RECTS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdpStartError {
    CertificateTrustRequired {
        host: String,
        port: u16,
        fingerprint: String,
        subject: Option<String>,
        not_after_utc: Option<i64>,
    },
    CertificateChanged {
        host: String,
        port: u16,
        expected_fingerprint: String,
        actual_fingerprint: String,
    },
    Failed(String),
}

impl fmt::Display for RdpStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CertificateTrustRequired { host, port, .. } => write!(
                f,
                "首次连接到 RDP 主机 {host}:{port}，需要确认服务器证书指纹后才能发送凭据"
            ),
            Self::CertificateChanged {
                host,
                port,
                expected_fingerprint,
                actual_fingerprint,
            } => write!(
                f,
                "RDP 主机 {host}:{port} 的证书指纹已变更（固定 {expected_fingerprint}，实际 {actual_fingerprint}），已拒绝连接"
            ),
            Self::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for RdpStartError {}

/// Receives one encoded damage frame at a time.
pub trait RdpFrameSink: Send + Sync {
    fn send_frame(&self, frame: &[u8]) -> Result<(), String>;
}

/// One rectangle of RGBA pixels belonging to the desktop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdpFrame {
    pub sequence: u32,
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub desktop_width: u16,
    pub desktop_height: u16,
    pub pixels: Vec<u8>,
}

impl RdpFrame {
    /// Encodes the frame as a fixed header plus tightly packed RGBA rows.
    ///
    /// Layout (little endian): sequence u32, x/y/w/h u16, desktop w/h u16,
    /// flags u16, reserved u16.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let expected = usize::from(self.width)
            .checked_mul(usize::from(self.height))
            .and_then(|pixels| pixels.checked_mul(4))
            .ok_or_else(|| "RDP 帧尺寸溢出".to_string())?;
        if self.pixels.len() != expected {
            return Err("RDP 帧像素长度与矩形尺寸不一致".to_string());
        }
        if self.width == 0
            || self.height == 0
            || self
                .x
                .checked_add(self.width)
                .is_none_or(|right| right > self.desktop_width)
            || self
                .y
                .checked_add(self.height)
                .is_none_or(|bottom| bottom > self.desktop_height)
        {
            return Err("RDP 帧矩形超出桌面范围".to_string());
        }

        let mut out = Vec::with_capacity(RDP_FRAME_HEADER_LEN + expected);
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(&self.x.to_le_bytes());
        out.extend_from_slice(&self.y.to_le_bytes());
        out.extend_from_slice(&self.width.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.desktop_width.to_le_bytes());
        out.extend_from_slice(&self.desktop_height.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // reserved
        out.extend_from_slice(&self.pixels);
        if out.len() > RDP_MAX_FRAME_BYTES {
            return Err("RDP 帧超出大小上限".to_string());
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdpPointerButton {
    Left,
    Middle,
    Right,
    X1,
    X2,
}

impl From<RdpPointerButton> for InputMouseButton {
    fn from(button: RdpPointerButton) -> Self {
        match button {
            RdpPointerButton::Left => Self::Left,
            RdpPointerButton::Middle => Self::Middle,
            RdpPointerButton::Right => Self::Right,
            RdpPointerButton::X1 => Self::X1,
            RdpPointerButton::X2 => Self::X2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RdpInputCommand {
    Key {
        code: String,
        pressed: bool,
    },
    PointerMove {
        x: u16,
        y: u16,
    },
    PointerButton {
        button: RdpPointerButton,
        pressed: bool,
    },
    Wheel {
        vertical: bool,
        units: i16,
    },
    Close,
}

/// Input event accepted over IPC, before scan-code mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum RdpInputEventDto {
    Key {
        code: String,
        pressed: bool,
    },
    PointerMove {
        x: u16,
        y: u16,
    },
    PointerButton {
        button: RdpPointerButtonDto,
        pressed: bool,
    },
    Wheel {
        vertical: bool,
        units: i16,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdpPointerButtonDto {
    Left,
    Middle,
    Right,
    X1,
    X2,
}

impl From<RdpInputEventDto> for RdpInputCommand {
    fn from(event: RdpInputEventDto) -> Self {
        match event {
            RdpInputEventDto::Key { code, pressed } => Self::Key { code, pressed },
            RdpInputEventDto::PointerMove { x, y } => Self::PointerMove { x, y },
            RdpInputEventDto::PointerButton { button, pressed } => Self::PointerButton {
                button: match button {
                    RdpPointerButtonDto::Left => RdpPointerButton::Left,
                    RdpPointerButtonDto::Middle => RdpPointerButton::Middle,
                    RdpPointerButtonDto::Right => RdpPointerButton::Right,
                    RdpPointerButtonDto::X1 => RdpPointerButton::X1,
                    RdpPointerButtonDto::X2 => RdpPointerButton::X2,
                },
                pressed,
            },
            RdpInputEventDto::Wheel { vertical, units } => Self::Wheel { vertical, units },
        }
    }
}

pub struct RdpSessionConfig {
    pub session_id: String,
    pub generation: u64,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub desktop_width: u16,
    pub desktop_height: u16,
    pub cert_store: RdpCertificateStore,
    pub frame_sink: Arc<dyn RdpFrameSink>,
    pub event_sink: Arc<dyn TerminalEventSink>,
    /// Invoked once when the session loop ends, with the disconnect reason.
    pub on_closed: Arc<dyn Fn(Option<String>) + Send + Sync>,
    pub cancel_token: Arc<AtomicBool>,
}

impl fmt::Debug for RdpSessionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RdpSessionConfig")
            .field("session_id", &self.session_id)
            .field("generation", &self.generation)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("desktop_width", &self.desktop_width)
            .field("desktop_height", &self.desktop_height)
            .finish()
    }
}

#[derive(Debug)]
pub struct RdpSessionHandle {
    input_tx: mpsc::UnboundedSender<RdpInputCommand>,
    cancel: Arc<AtomicBool>,
    pub generation: u64,
}

impl RdpSessionHandle {
    pub fn send_input(&self, command: RdpInputCommand) -> Result<(), String> {
        self.input_tx
            .send(command)
            .map_err(|_| "RDP 会话已断开，无法发送输入".to_string())
    }

    /// Requests a graceful stop. Safe to call more than once.
    pub fn close(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
}

/// Splits a username into the RDP domain and user parts.
///
/// `DOMAIN\user` becomes `(Some("DOMAIN"), "user")`; a UPN (`user@realm`) is
/// passed through untouched because CredSSP carries the realm in the name.
pub fn split_rdp_username(username: &str) -> (Option<String>, String) {
    let trimmed = username.trim();
    if let Some((domain, user)) = trimmed.split_once('\\') {
        let domain = domain.trim();
        let user = user.trim();
        if !domain.is_empty() && !user.is_empty() {
            return (Some(domain.to_string()), user.to_string());
        }
    }
    (None, trimmed.to_string())
}

fn validate_config(config: &RdpSessionConfig) -> Result<(), String> {
    let host = config.host.trim();
    if host.is_empty() || host.len() > 255 {
        return Err("RDP 主机地址无效".to_string());
    }
    if host
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '/' || c == '@')
    {
        return Err("RDP 主机地址包含非法字符".to_string());
    }
    if config.port == 0 {
        return Err("RDP 端口必须大于 0".to_string());
    }
    if config.username.trim().is_empty() {
        return Err("RDP 需要用户名".to_string());
    }
    if config.username.len() > 256 || config.username.chars().any(|c| c.is_control()) {
        return Err("RDP 用户名包含非法字符".to_string());
    }
    if config.password.len() > 4096 {
        return Err("RDP 密码长度超出上限".to_string());
    }
    if !(RDP_MIN_DESKTOP_WIDTH..=RDP_MAX_DESKTOP_WIDTH).contains(&config.desktop_width)
        || !(RDP_MIN_DESKTOP_HEIGHT..=RDP_MAX_DESKTOP_HEIGHT).contains(&config.desktop_height)
    {
        return Err(format!(
            "RDP 桌面尺寸必须在 {}×{} 到 {}×{} 之间",
            RDP_MIN_DESKTOP_WIDTH,
            RDP_MIN_DESKTOP_HEIGHT,
            RDP_MAX_DESKTOP_WIDTH,
            RDP_MAX_DESKTOP_HEIGHT
        ));
    }
    Ok(())
}

fn connector_config(username: &str, password: &str, width: u16, height: u16) -> ConnectorConfig {
    let (domain, user) = split_rdp_username(username);
    ConnectorConfig {
        desktop_size: DesktopSize { width, height },
        desktop_scale_factor: 100,
        // NLA only: never negotiate legacy TLS / Standard RDP Security.
        enable_tls: false,
        enable_credssp: true,
        credentials: Credentials::UsernamePassword {
            username: user,
            password: password.to_string(),
        },
        domain,
        client_build: 0,
        client_name: "Shellaxon".to_string(),
        keyboard_type: ironrdp_pdu::gcc::KeyboardType::IbmEnhanced,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0,
        ime_file_name: String::new(),
        // Advertise no bitmap codecs: the legacy decoder in this IronRDP
        // generation panics on RemoteFX frames, and the viewer only needs raw
        // bitmaps for a small, pinned desktop.
        bitmap: Some(ironrdp_connector::BitmapConfig {
            lossy_compression: false,
            color_depth: 32,
            codecs: ironrdp_pdu::rdp::capability_sets::BitmapCodecs(Vec::new()),
        }),
        dig_product_id: "Shellaxon".to_string(),
        client_dir: String::new(),
        platform: ironrdp_pdu::rdp::capability_sets::MajorPlatformType::UNSPECIFIED,
        hardware_id: None,
        // Do not leak the account name in the pre-TLS NEGO cookie.
        request_data: Some(ironrdp_pdu::nego::NegoRequestData::cookie(
            "shellaxon".to_string(),
        )),
        autologon: true,
        no_audio_playback: true,
        license_cache: None,
        no_server_pointer: true,
        pointer_software_rendering: false,
        performance_flags: PerformanceFlags::default(),
    }
}

// ---------------------------------------------------------------------------
// TLS with certificate pinning
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct PinnedCertificateVerifier {
    expected_fingerprint: Option<String>,
    observed: Arc<Mutex<Option<ObservedRdpCertificate>>>,
    provider: Arc<tokio_rustls::rustls::crypto::CryptoProvider>,
}

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for PinnedCertificateVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
        _server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Result<tokio_rustls::rustls::client::danger::ServerCertVerified, tokio_rustls::rustls::Error>
    {
        let observed = ObservedRdpCertificate::from_der(end_entity.as_ref());
        let actual_matches = self
            .expected_fingerprint
            .as_deref()
            .map(|expected| expected.eq_ignore_ascii_case(&observed.fingerprint_sha256));

        if let Ok(mut slot) = self.observed.lock() {
            *slot = Some(observed);
        }

        match actual_matches {
            Some(true) => Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion()),
            Some(false) => Err(tokio_rustls::rustls::Error::General(
                "rdp_certificate_changed".to_string(),
            )),
            None => Err(tokio_rustls::rustls::Error::General(
                "rdp_certificate_trust_required".to_string(),
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        tokio_rustls::rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        tokio_rustls::rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

type BoxedStream = Box<dyn AsyncReadWrite + Unpin + Send + Sync>;
type UpgradedFramed = TokioFramed<BoxedStream>;

trait AsyncReadWrite: tokio::io::AsyncRead + tokio::io::AsyncWrite {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite> AsyncReadWrite for T {}

type PinnedTlsStream = tokio_rustls::client::TlsStream<TcpStream>;

async fn pinned_tls_connect(
    stream: TcpStream,
    host: &str,
    port: u16,
    expected_fingerprint: Option<&str>,
) -> Result<(PinnedTlsStream, Vec<u8>, ObservedRdpCertificate), RdpStartError> {
    let provider = tokio_rustls::rustls::crypto::ring::default_provider();
    let observed = Arc::new(Mutex::new(None));
    let verifier = Arc::new(PinnedCertificateVerifier {
        expected_fingerprint: expected_fingerprint.map(str::to_string),
        observed: observed.clone(),
        provider: Arc::new(provider.clone()),
    });

    let mut config = tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| RdpStartError::Failed(format!("RDP TLS 配置失败: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.resumption = tokio_rustls::rustls::client::Resumption::disabled();

    let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| RdpStartError::Failed("RDP 主机名不能用于 TLS".to_string()))?;

    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tls_stream = connector
        .connect(server_name, stream)
        .await
        .map_err(|error| {
            let observed = observed.lock().ok().and_then(|slot| slot.clone());
            classify_tls_error(error, host, port, expected_fingerprint, observed)
        })?;

    let certificate = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .ok_or_else(|| RdpStartError::Failed("RDP 服务器未提供证书".to_string()))?
        .as_ref()
        .to_vec();
    let observed = ObservedRdpCertificate::from_der(&certificate);
    Ok((tls_stream, certificate, observed))
}

fn classify_tls_error(
    error: io::Error,
    host: &str,
    port: u16,
    expected_fingerprint: Option<&str>,
    observed: Option<ObservedRdpCertificate>,
) -> RdpStartError {
    let debug = format!("{error} {error:?}");
    if debug.contains("rdp_certificate_trust_required") {
        if let Some(observed) = observed {
            return RdpStartError::CertificateTrustRequired {
                host: host.to_string(),
                port,
                fingerprint: observed.fingerprint_sha256,
                subject: observed.subject,
                not_after_utc: observed.not_after_utc,
            };
        }
    }
    if debug.contains("rdp_certificate_changed") {
        if let (Some(expected), Some(observed)) = (expected_fingerprint, observed) {
            return RdpStartError::CertificateChanged {
                host: host.to_string(),
                port,
                expected_fingerprint: expected.to_string(),
                actual_fingerprint: observed.fingerprint_sha256,
            };
        }
    }
    RdpStartError::Failed(format!(
        "RDP TLS 握手失败: {}",
        crate::security::redaction::sanitize_error_message(&error.to_string())
    ))
}

fn server_public_key(der: &[u8]) -> Result<Vec<u8>, RdpStartError> {
    use x509_cert::der::Decode as _;
    let cert = x509_cert::Certificate::from_der(der)
        .map_err(|e| RdpStartError::Failed(format!("RDP 服务器证书解析失败: {e}")))?;
    cert.tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes()
        .map(|bytes| bytes.to_vec())
        .ok_or_else(|| RdpStartError::Failed("RDP 服务器证书缺少公钥".to_string()))
}

struct NoNetworkClient;

impl AsyncNetworkClient for NoNetworkClient {
    fn send<'a>(
        &'a mut self,
        _network_request: &'a NetworkRequest,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = ironrdp_connector::ConnectorResult<Vec<u8>>> + 'a>,
    > {
        Box::pin(async {
            Err(ironrdp_connector::general_err!(
                "RDP Kerberos 网络请求不受支持"
            ))
        })
    }
}

// ---------------------------------------------------------------------------
// Session start
// ---------------------------------------------------------------------------

async fn establish_connection(
    config: &RdpSessionConfig,
) -> Result<(UpgradedFramed, ConnectionResult), RdpStartError> {
    let host = config.host.trim().to_string();
    let tcp = TcpStream::connect((host.as_str(), config.port))
        .await
        .map_err(|e| {
            RdpStartError::Failed(format!(
                "RDP TCP 连接失败: {}",
                crate::security::redaction::sanitize_error_message(&e.to_string())
            ))
        })?;
    tcp.set_nodelay(true).ok();
    let client_addr = tcp
        .local_addr()
        .map_err(|e| RdpStartError::Failed(format!("RDP 读取本地地址失败: {e}")))?;

    let existing_pin = config
        .cert_store
        .get(&host, config.port)
        .map_err(RdpStartError::Failed)?
        .map(|record| record.fingerprint_sha256);

    let mut framed = TokioFramed::new(tcp);
    let mut connector = ClientConnector::new(
        connector_config(
            &config.username,
            &config.password,
            config.desktop_width,
            config.desktop_height,
        ),
        client_addr,
    );

    let should_upgrade = connect_begin(&mut framed, &mut connector)
        .await
        .map_err(|e| RdpStartError::Failed(format!("RDP 协商失败: {e}")))?;

    let (tcp, leftover) = framed.into_inner();
    let (tls_stream, certificate, observed) =
        pinned_tls_connect(tcp, &host, config.port, existing_pin.as_deref()).await?;

    // The verifier already enforced the pin before any RDP byte was sent. Refresh
    // `last_verified_utc` and fail closed if the pin changed while connecting.
    if existing_pin.is_some() {
        match config.cert_store.verify(
            &host,
            config.port,
            &observed,
            chrono::Utc::now().timestamp(),
        ) {
            Ok(RdpCertificateVerification::Trusted) => {}
            Ok(RdpCertificateVerification::Changed {
                expected_fingerprint,
                actual_fingerprint,
                ..
            }) => {
                return Err(RdpStartError::CertificateChanged {
                    host,
                    port: config.port,
                    expected_fingerprint,
                    actual_fingerprint,
                });
            }
            Ok(RdpCertificateVerification::FirstUseRequired { .. }) => {
                return Err(RdpStartError::Failed(
                    "RDP 证书固定状态在连接期间丢失，已拒绝继续".to_string(),
                ));
            }
            Err(error) => return Err(RdpStartError::Failed(error)),
        }
    }

    let upgraded = mark_as_upgraded(should_upgrade, &mut connector);
    let stream: BoxedStream = Box::new(tls_stream);
    let mut framed = TokioFramed::new_with_leftover(stream, leftover);

    let public_key = server_public_key(&certificate)?;
    let mut network_client = NoNetworkClient;
    let result = connect_finalize(
        upgraded,
        &mut framed,
        connector,
        ServerName::new(host),
        public_key,
        Some(&mut network_client),
        None,
    )
    .await
    .map_err(|e| {
        RdpStartError::Failed(format!(
            "RDP 连接失败: {}",
            crate::security::redaction::sanitize_error_message(&e.to_string())
        ))
    })?;

    Ok((framed, result))
}

async fn establish_connection_with_timeout(
    config: &RdpSessionConfig,
    budget: Duration,
) -> Result<(UpgradedFramed, ConnectionResult), RdpStartError> {
    let cancelled = async {
        while !config.cancel_token.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    tokio::select! {
        biased;
        _ = cancelled => Err(RdpStartError::Failed("RDP 连接已取消".to_string())),
        result = tokio::time::timeout(budget, establish_connection(config)) => {
            result.map_err(|_| RdpStartError::Failed("RDP 连接或认证超时".to_string()))?
        }
    }
}

/// Prevents sspi's Negotiate package from probing DNS for a Kerberos KDC.
///
/// IronRDP's CredSSP path uses the Negotiate package. When no KDC URL is
/// configured, sspi performs DNS SRV discovery for every credential/context
/// initialization; against a realm that does not exist, each query blocks for
/// seconds and the RDP handshake appears hung. An empty override makes
/// discovery return immediately without selecting Kerberos, so NTLM is used
/// directly. This client only supports NTLM CredSSP; Kerberos is not offered.
fn ensure_fast_ntlm_negotiation() {
    if std::env::var_os("SSPI_KDC_URL").is_none() {
        std::env::set_var("SSPI_KDC_URL", "");
    }
}

/// Connects and starts the session loop.
///
/// Returns only after the TLS pin is verified and the RDP connection sequence
/// (including CredSSP) completed. Callers therefore never see a session that has
/// not proven the server identity.
///
/// IronRDP's session state is not `Send` (it owns service-channel processors), so
/// the connection and the session loop run on a dedicated thread with a
/// single-threaded runtime. Only the `Send` handle crosses back.
pub async fn open_rdp_session(
    mut config: RdpSessionConfig,
) -> Result<RdpSessionHandle, RdpStartError> {
    validate_config(&config).map_err(RdpStartError::Failed)?;
    ensure_fast_ntlm_negotiation();

    let (mut result_tx, result_rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("shellaxon-rdp".to_string())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = result_tx.send(Err(RdpStartError::Failed(format!(
                        "RDP 运行时初始化失败: {error}"
                    ))));
                    return;
                }
            };

            runtime.block_on(async move {
                let connection = tokio::select! {
                    biased;
                    _ = result_tx.closed() => return,
                    result = establish_connection_with_timeout(&config, RDP_CONNECT_TIMEOUT) => result,
                };
                let (framed, result) = match connection {
                    Ok(connection) => connection,
                    Err(error) => {
                        let _ = result_tx.send(Err(error));
                        return;
                    }
                };
                // The credential is only needed for CredSSP; do not retain it for
                // the lifetime of the desktop session.
                config.password = String::new();

                if config.cancel_token.load(Ordering::SeqCst) {
                    let _ =
                        result_tx.send(Err(RdpStartError::Failed("RDP 连接已取消".to_string())));
                    return;
                }

                let desktop_size = result.desktop_size;
                if desktop_size.width == 0 || desktop_size.width > RDP_MAX_DESKTOP_WIDTH
                    || desktop_size.height == 0 || desktop_size.height > RDP_MAX_DESKTOP_HEIGHT
                {
                    let _ = result_tx.send(Err(RdpStartError::Failed("RDP 桌面尺寸超出支持范围".to_string())));
                    return;
                }
                let image =
                    DecodedImage::new(PixelFormat::RgbA32, desktop_size.width, desktop_size.height);
                let stage = ActiveStage::new(result);

                let (input_tx, input_rx) = mpsc::unbounded_channel();
                let handle = RdpSessionHandle {
                    input_tx,
                    cancel: config.cancel_token.clone(),
                    generation: config.generation,
                };

                if result_tx.send(Ok(handle)).is_err() {
                    // The caller gave up waiting; do not start an untracked session.
                    return;
                }

                run_session(
                    framed,
                    stage,
                    image,
                    input_rx,
                    config.frame_sink,
                    config.event_sink,
                    config.session_id,
                    config.generation,
                    config.cancel_token,
                    config.on_closed,
                )
                .await;
            });
        })
        .map_err(|error| RdpStartError::Failed(format!("RDP 线程启动失败: {error}")))?;

    result_rx
        .await
        .map_err(|_| RdpStartError::Failed("RDP 会话线程提前退出".to_string()))?
}

// ---------------------------------------------------------------------------
// Session loop
// ---------------------------------------------------------------------------

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

enum RdpStep {
    Continue,
    Closed(Option<String>),
}

#[allow(clippy::too_many_arguments)]
async fn run_session(
    framed: UpgradedFramed,
    mut stage: ActiveStage,
    mut image: DecodedImage,
    mut input_rx: mpsc::UnboundedReceiver<RdpInputCommand>,
    frame_sink: Arc<dyn RdpFrameSink>,
    event_sink: Arc<dyn TerminalEventSink>,
    session_id: String,
    generation: u64,
    cancel: Arc<AtomicBool>,
    on_closed: Arc<dyn Fn(Option<String>) + Send + Sync>,
) {
    let desktop_width = image.width();
    let desktop_height = image.height();
    let mut database = Database::new();
    let mut sequence = 0u32;
    let mut failure: Option<String> = None;
    let mut close_reason: Option<String> = None;

    // Reading and input handling run in one task. Splitting the framed stream is
    // what lets the select arms borrow the reader and writer independently.
    let (mut reader, mut writer) = ironrdp_tokio::split_tokio_framed(framed);

    loop {
        if cancel.load(Ordering::SeqCst) {
            break;
        }

        let step: Result<RdpStep, String> = tokio::select! {
            biased;
            _ = tokio::time::sleep(Duration::from_millis(200)) => continue,
            command = input_rx.recv() => {
                match command {
                    None => Ok(RdpStep::Closed(Some("RDP 输入通道已关闭".to_string()))),
                    Some(RdpInputCommand::Close) => Ok(RdpStep::Closed(None)),
                    Some(command) => {
                        apply_input_command(
                            &mut writer,
                            &mut stage,
                            &mut image,
                            &mut database,
                            command,
                            desktop_width,
                            desktop_height,
                            &cancel,
                        ).await
                    }
                }
            }
            read = reader.read_pdu() => {
                match read {
                    Ok((action, frame)) => {
                        process_server_frame(
                            &mut writer,
                            &mut stage,
                            &mut image,
                            action,
                            &frame,
                            &frame_sink,
                            &mut sequence,
                            desktop_width,
                            desktop_height,
                            &cancel,
                        ).await
                    }
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                        Err("RDP 服务器已关闭连接".to_string())
                    }
                    Err(error) => Err(format!(
                        "RDP 连接中断: {}",
                        crate::security::redaction::sanitize_error_message(&error.to_string())
                    )),
                }
            }
        };

        match step {
            Ok(RdpStep::Continue) => continue,
            Ok(RdpStep::Closed(reason)) => {
                close_reason = reason;
                break;
            }
            Err(error) => {
                failure = Some(error);
                break;
            }
        }
    }

    if cancel.load(Ordering::SeqCst) {
        // Best-effort logoff; a dead or hostile server must not block teardown.
        if let Ok(outputs) = stage.graceful_shutdown() {
            let _ = tokio::time::timeout(
                Duration::from_millis(500),
                write_outputs(&mut writer, outputs, &cancel),
            )
            .await;
        }
    }

    let (state, error_message) = match failure {
        Some(message) => (TerminalLifecycleState::Error, Some(message)),
        None => (TerminalLifecycleState::Disconnected, close_reason),
    };

    let _ = event_sink.emit_state(&TerminalStateEvent {
        session_id: session_id.clone(),
        generation,
        sequence: 1,
        state,
        exit_status: None,
        error_message: error_message.clone(),
        timestamp_utc: now(),
    });

    on_closed(error_message);
}

async fn wait_for_session_cancel(cancel: &AtomicBool) {
    while !cancel.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn write_outputs<W>(
    writer: &mut W,
    outputs: Vec<ActiveStageOutput>,
    cancel: &AtomicBool,
) -> Result<RdpStep, String>
where
    W: FramedWrite,
{
    for output in outputs {
        match write_output(writer, output, cancel).await? {
            RdpStep::Continue => {}
            closed => return Ok(closed),
        }
    }
    Ok(RdpStep::Continue)
}

async fn write_output<W>(
    writer: &mut W,
    output: ActiveStageOutput,
    cancel: &AtomicBool,
) -> Result<RdpStep, String>
where
    W: FramedWrite,
{
    match output {
        ActiveStageOutput::ResponseFrame(frame) => {
            // A stuck network write must not keep a closing session alive. The
            // future is dropped on cancel and the framed stream is then closed.
            let write = writer.write_all(&frame);
            tokio::select! {
                biased;
                _ = wait_for_session_cancel(cancel) => Ok(RdpStep::Closed(None)),
                result = write => {
                    result.map_err(|e| format!("RDP 响应写入失败: {e}"))?;
                    Ok(RdpStep::Continue)
                }
            }
        }
        ActiveStageOutput::Terminate(reason) => Ok(RdpStep::Closed(Some(format!(
            "RDP 服务器终止会话: {reason}"
        )))),
        ActiveStageOutput::DeactivateAll(_) => Ok(RdpStep::Closed(Some(
            "RDP 服务器请求重新协商桌面（当前版本不支持动态调整）".to_string(),
        ))),
        _ => Ok(RdpStep::Continue),
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_server_frame<W>(
    writer: &mut W,
    stage: &mut ActiveStage,
    image: &mut DecodedImage,
    action: ironrdp_pdu::Action,
    frame: &[u8],
    sink: &Arc<dyn RdpFrameSink>,
    sequence: &mut u32,
    desktop_width: u16,
    desktop_height: u16,
    cancel: &AtomicBool,
) -> Result<RdpStep, String>
where
    W: FramedWrite,
{
    let outputs = stage
        .process(image, action, frame)
        .map_err(|e| format!("RDP 会话协议错误: {e}"))?;

    let mut damage = Vec::new();
    for output in outputs {
        match output {
            ActiveStageOutput::GraphicsUpdate(rect) => damage.push(rect),
            other => match write_output(writer, other, cancel).await? {
                RdpStep::Continue => {}
                closed => return Ok(closed),
            },
        }
    }

    if !damage.is_empty() {
        send_damage(
            image,
            &damage,
            sink,
            sequence,
            desktop_width,
            desktop_height,
        )?;
    }

    Ok(RdpStep::Continue)
}

#[allow(clippy::too_many_arguments)]
async fn apply_input_command<W>(
    writer: &mut W,
    stage: &mut ActiveStage,
    image: &mut DecodedImage,
    database: &mut Database,
    command: RdpInputCommand,
    desktop_width: u16,
    desktop_height: u16,
    cancel: &AtomicBool,
) -> Result<RdpStep, String>
where
    W: FramedWrite,
{
    let operations = command_to_operations(command, desktop_width, desktop_height);
    if operations.is_empty() {
        return Ok(RdpStep::Continue);
    }
    if operations.len() > MAX_INPUT_EVENTS_PER_BATCH {
        return Err("RDP 输入事件批量超出上限".to_string());
    }

    let events = database.apply(operations);
    let outputs = stage
        .process_fastpath_input(image, &events)
        .map_err(|e| format!("RDP 输入编码失败: {e}"))?;
    write_outputs(writer, outputs, cancel).await
}

fn command_to_operations(
    command: RdpInputCommand,
    desktop_width: u16,
    desktop_height: u16,
) -> Vec<Operation> {
    match command {
        RdpInputCommand::Key { code, pressed } => match scancode_for_code(&code) {
            Some(scancode) if pressed => vec![Operation::KeyPressed(scancode)],
            Some(scancode) => vec![Operation::KeyReleased(scancode)],
            None => Vec::new(),
        },
        RdpInputCommand::PointerMove { x, y } => {
            vec![Operation::MouseMove(ironrdp_input::MousePosition {
                x: x.min(desktop_width.saturating_sub(1)),
                y: y.min(desktop_height.saturating_sub(1)),
            })]
        }
        RdpInputCommand::PointerButton { button, pressed } => {
            if pressed {
                vec![Operation::MouseButtonPressed(button.into())]
            } else {
                vec![Operation::MouseButtonReleased(button.into())]
            }
        }
        RdpInputCommand::Wheel { vertical, units } => {
            if units == 0 {
                Vec::new()
            } else {
                vec![Operation::WheelRotations(WheelRotations {
                    is_vertical: vertical,
                    rotation_units: units,
                })]
            }
        }
        RdpInputCommand::Close => Vec::new(),
    }
}

/// Maps a DOM `KeyboardEvent.code` to a PC/AT set-1 scan code.
///
/// Unknown keys are dropped instead of being guessed: sending a wrong scan code
/// could type into a privileged prompt.
pub fn scancode_for_code(code: &str) -> Option<Scancode> {
    let (extended, value) = match code {
        "Escape" => (false, 0x01),
        "Digit1" => (false, 0x02),
        "Digit2" => (false, 0x03),
        "Digit3" => (false, 0x04),
        "Digit4" => (false, 0x05),
        "Digit5" => (false, 0x06),
        "Digit6" => (false, 0x07),
        "Digit7" => (false, 0x08),
        "Digit8" => (false, 0x09),
        "Digit9" => (false, 0x0A),
        "Digit0" => (false, 0x0B),
        "Minus" => (false, 0x0C),
        "Equal" => (false, 0x0D),
        "Backspace" => (false, 0x0E),
        "Tab" => (false, 0x0F),
        "KeyQ" => (false, 0x10),
        "KeyW" => (false, 0x11),
        "KeyE" => (false, 0x12),
        "KeyR" => (false, 0x13),
        "KeyT" => (false, 0x14),
        "KeyY" => (false, 0x15),
        "KeyU" => (false, 0x16),
        "KeyI" => (false, 0x17),
        "KeyO" => (false, 0x18),
        "KeyP" => (false, 0x19),
        "BracketLeft" => (false, 0x1A),
        "BracketRight" => (false, 0x1B),
        "Enter" => (false, 0x1C),
        "ControlLeft" => (false, 0x1D),
        "KeyA" => (false, 0x1E),
        "KeyS" => (false, 0x1F),
        "KeyD" => (false, 0x20),
        "KeyF" => (false, 0x21),
        "KeyG" => (false, 0x22),
        "KeyH" => (false, 0x23),
        "KeyJ" => (false, 0x24),
        "KeyK" => (false, 0x25),
        "KeyL" => (false, 0x26),
        "Semicolon" => (false, 0x27),
        "Quote" => (false, 0x28),
        "Backquote" => (false, 0x29),
        "ShiftLeft" => (false, 0x2A),
        "Backslash" => (false, 0x2B),
        "KeyZ" => (false, 0x2C),
        "KeyX" => (false, 0x2D),
        "KeyC" => (false, 0x2E),
        "KeyV" => (false, 0x2F),
        "KeyB" => (false, 0x30),
        "KeyN" => (false, 0x31),
        "KeyM" => (false, 0x32),
        "Comma" => (false, 0x33),
        "Period" => (false, 0x34),
        "Slash" => (false, 0x35),
        "ShiftRight" => (false, 0x36),
        "NumpadMultiply" => (false, 0x37),
        "AltLeft" => (false, 0x38),
        "Space" => (false, 0x39),
        "CapsLock" => (false, 0x3A),
        "F1" => (false, 0x3B),
        "F2" => (false, 0x3C),
        "F3" => (false, 0x3D),
        "F4" => (false, 0x3E),
        "F5" => (false, 0x3F),
        "F6" => (false, 0x40),
        "F7" => (false, 0x41),
        "F8" => (false, 0x42),
        "F9" => (false, 0x43),
        "F10" => (false, 0x44),
        "NumLock" => (false, 0x45),
        "ScrollLock" => (false, 0x46),
        "Numpad7" => (false, 0x47),
        "Numpad8" => (false, 0x48),
        "Numpad9" => (false, 0x49),
        "NumpadSubtract" => (false, 0x4A),
        "Numpad4" => (false, 0x4B),
        "Numpad5" => (false, 0x4C),
        "Numpad6" => (false, 0x4D),
        "NumpadAdd" => (false, 0x4E),
        "Numpad1" => (false, 0x4F),
        "Numpad2" => (false, 0x50),
        "Numpad3" => (false, 0x51),
        "Numpad0" => (false, 0x52),
        "NumpadDecimal" => (false, 0x53),
        "IntlBackslash" => (false, 0x56),
        "F11" => (false, 0x57),
        "F12" => (false, 0x58),
        "NumpadEqual" => (false, 0x59),
        "IntlRo" => (false, 0x73),
        "KanaMode" => (false, 0x70),
        "Convert" => (false, 0x79),
        "NonConvert" => (false, 0x7B),
        "IntlYen" => (false, 0x7D),
        "NumpadEnter" => (true, 0x1C),
        "ControlRight" => (true, 0x1D),
        "NumpadDivide" => (true, 0x35),
        "PrintScreen" => (true, 0x37),
        "AltRight" => (true, 0x38),
        "Home" => (true, 0x47),
        "ArrowUp" => (true, 0x48),
        "PageUp" => (true, 0x49),
        "ArrowLeft" => (true, 0x4B),
        "ArrowRight" => (true, 0x4D),
        "End" => (true, 0x4F),
        "ArrowDown" => (true, 0x50),
        "PageDown" => (true, 0x51),
        "Insert" => (true, 0x52),
        "Delete" => (true, 0x53),
        "MetaLeft" => (true, 0x5B),
        "MetaRight" => (true, 0x5C),
        "ContextMenu" => (true, 0x5D),
        _ => return None,
    };
    Some(Scancode::from_u8(extended, value))
}

fn rect_area(rect: &InclusiveRectangle) -> u32 {
    (u32::from(rect.right) - u32::from(rect.left) + 1)
        * (u32::from(rect.bottom) - u32::from(rect.top) + 1)
}

fn union_rect(a: &InclusiveRectangle, b: &InclusiveRectangle) -> InclusiveRectangle {
    InclusiveRectangle {
        left: a.left.min(b.left),
        top: a.top.min(b.top),
        right: a.right.max(b.right),
        bottom: a.bottom.max(b.bottom),
    }
}

/// Collapses damage into a bounded set of rectangles.
///
/// One bounding box is cheaper than many small sends when the rectangles are
/// close together. Scattered damage keeps its individual rectangles so a large
/// mostly-unchanged desktop is not retransmitted.
pub fn coalesce_damage(rects: &[InclusiveRectangle]) -> Vec<InclusiveRectangle> {
    if rects.is_empty() {
        return Vec::new();
    }
    if rects.len() == 1 {
        return vec![rects[0].clone()];
    }

    let mut union = rects[0].clone();
    let mut sum_area = 0u32;
    for rect in rects {
        union = union_rect(&union, rect);
        sum_area = sum_area.saturating_add(rect_area(rect));
    }

    if rects.len() > MAX_DAMAGE_RECTS || sum_area.saturating_mul(2) >= rect_area(&union) {
        return vec![union];
    }

    let mut unique: Vec<InclusiveRectangle> = Vec::new();
    for rect in rects {
        if !unique.contains(rect) {
            unique.push(rect.clone());
        }
    }
    unique
}

fn copy_rect_rows(
    data: &[u8],
    stride: usize,
    desktop_width: u16,
    desktop_height: u16,
    rect: &InclusiveRectangle,
) -> Result<Vec<u8>, String> {
    if rect.left > rect.right
        || rect.top > rect.bottom
        || rect.right >= desktop_width
        || rect.bottom >= desktop_height
    {
        return Err("RDP 损坏矩形超出桌面范围".to_string());
    }
    let row_bytes = usize::from(rect.right - rect.left + 1)
        .checked_mul(4)
        .ok_or_else(|| "RDP 行长度溢出".to_string())?;
    let row_count = usize::from(rect.bottom - rect.top + 1);
    let mut out = Vec::with_capacity(
        row_bytes
            .checked_mul(row_count)
            .ok_or_else(|| "RDP 帧长度溢出".to_string())?,
    );

    for row in rect.top..=rect.bottom {
        let start = usize::from(row)
            .checked_mul(stride)
            .and_then(|base| base.checked_add(usize::from(rect.left) * 4))
            .ok_or_else(|| "RDP 行偏移溢出".to_string())?;
        let end = start
            .checked_add(row_bytes)
            .ok_or_else(|| "RDP 行终点溢出".to_string())?;
        let slice = data
            .get(start..end)
            .ok_or_else(|| "RDP 像素数据越界".to_string())?;
        out.extend_from_slice(slice);
    }

    Ok(out)
}

fn send_damage(
    image: &DecodedImage,
    damage: &[InclusiveRectangle],
    sink: &Arc<dyn RdpFrameSink>,
    sequence: &mut u32,
    desktop_width: u16,
    desktop_height: u16,
) -> Result<(), String> {
    let stride = image.stride();
    let data = image.data();

    for rect in coalesce_damage(damage) {
        let pixels = copy_rect_rows(data, stride, desktop_width, desktop_height, &rect)?;
        let frame = RdpFrame {
            sequence: *sequence,
            x: rect.left,
            y: rect.top,
            width: rect.right - rect.left + 1,
            height: rect.bottom - rect.top + 1,
            desktop_width,
            desktop_height,
            pixels,
        };
        let encoded = frame.encode()?;
        sink.send_frame(&encoded)?;
        *sequence = (*sequence).wrapping_add(1);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rect(left: u16, top: u16, right: u16, bottom: u16) -> InclusiveRectangle {
        InclusiveRectangle {
            left,
            top,
            right,
            bottom,
        }
    }

    #[test]
    fn username_domain_split_is_explicit() {
        assert_eq!(
            split_rdp_username("CORP\\alice"),
            (Some("CORP".to_string()), "alice".to_string())
        );
        assert_eq!(
            split_rdp_username("alice@corp.example"),
            (None, "alice@corp.example".to_string())
        );
        assert_eq!(split_rdp_username("  alice  "), (None, "alice".to_string()));
        assert_eq!(split_rdp_username("\\alice"), (None, "\\alice".to_string()));
    }

    #[test]
    fn frame_header_layout_is_stable() {
        let frame = RdpFrame {
            sequence: 7,
            x: 2,
            y: 3,
            width: 2,
            height: 1,
            desktop_width: 16,
            desktop_height: 16,
            pixels: vec![1, 2, 3, 4, 5, 6, 7, 8],
        };
        let encoded = frame.encode().unwrap();
        assert_eq!(encoded.len(), RDP_FRAME_HEADER_LEN + 8);
        assert_eq!(u32::from_le_bytes(encoded[0..4].try_into().unwrap()), 7);
        assert_eq!(u16::from_le_bytes(encoded[4..6].try_into().unwrap()), 2);
        assert_eq!(u16::from_le_bytes(encoded[6..8].try_into().unwrap()), 3);
        assert_eq!(u16::from_le_bytes(encoded[8..10].try_into().unwrap()), 2);
        assert_eq!(u16::from_le_bytes(encoded[10..12].try_into().unwrap()), 1);
        assert_eq!(u16::from_le_bytes(encoded[12..14].try_into().unwrap()), 16);
        assert_eq!(u16::from_le_bytes(encoded[14..16].try_into().unwrap()), 16);
        assert_eq!(&encoded[RDP_FRAME_HEADER_LEN..], &[1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn frame_rejects_out_of_bounds_or_short_pixels() {
        let base = RdpFrame {
            sequence: 0,
            x: 15,
            y: 0,
            width: 2,
            height: 1,
            desktop_width: 16,
            desktop_height: 16,
            pixels: vec![0; 8],
        };
        assert!(base.encode().is_err());

        let mut short = base.clone();
        short.x = 0;
        short.pixels.truncate(4);
        assert!(short.encode().is_err());
    }

    #[test]
    fn damage_coalesces_close_rectangles_and_keeps_scattered_ones() {
        let close = coalesce_damage(&[rect(0, 0, 3, 3), rect(4, 0, 7, 3)]);
        assert_eq!(close, vec![rect(0, 0, 7, 3)]);

        let scattered = coalesce_damage(&[rect(0, 0, 1, 1), rect(1900, 1100, 1901, 1101)]);
        assert_eq!(scattered.len(), 2);

        assert!(coalesce_damage(&[]).is_empty());
    }

    #[test]
    fn rect_copy_packs_rows_without_stride_padding() {
        let stride = 6 * 4;
        let mut data = Vec::new();
        for row in 0..4u8 {
            for column in 0..6u8 {
                data.extend_from_slice(&[row, column, 0, 255]);
            }
        }

        let copied = copy_rect_rows(&data, stride, 6, 4, &rect(2, 1, 4, 2)).unwrap();
        assert_eq!(copied.len(), 3 * 2 * 4);
        assert_eq!(&copied[0..4], &[1, 2, 0, 255]);
        assert_eq!(&copied[4..8], &[1, 3, 0, 255]);
        assert_eq!(&copied[12..16], &[2, 2, 0, 255]);
        assert!(copy_rect_rows(&data, stride, 6, 4, &rect(5, 3, 6, 3)).is_err());
    }

    #[test]
    fn scancodes_cover_common_and_extended_keys() {
        let (extended, code) = scancode_for_code("KeyA").unwrap().as_u8();
        assert!(!extended);
        assert_eq!(code, 0x1E);

        let (extended, code) = scancode_for_code("ArrowUp").unwrap().as_u8();
        assert!(extended);
        assert_eq!(code, 0x48);

        let (extended, code) = scancode_for_code("NumpadEnter").unwrap().as_u8();
        assert!(extended);
        assert_eq!(code, 0x1C);

        assert!(scancode_for_code("Unidentified").is_none());
        assert!(scancode_for_code("F13").is_none());
    }

    #[test]
    fn pointer_coordinates_are_clamped_to_desktop() {
        let operations =
            command_to_operations(RdpInputCommand::PointerMove { x: 50, y: 50 }, 16, 10);
        match &operations[0] {
            Operation::MouseMove(position) => {
                assert_eq!(position.x, 15);
                assert_eq!(position.y, 9);
            }
            other => panic!("unexpected operation: {other:?}"),
        }
    }

    #[test]
    fn wheel_zero_is_not_sent() {
        let operations = command_to_operations(
            RdpInputCommand::Wheel {
                vertical: true,
                units: 0,
            },
            800,
            600,
        );
        assert!(operations.is_empty());
    }

    #[test]
    fn config_rejects_unsafe_or_oversized_values() {
        fn config() -> RdpSessionConfig {
            RdpSessionConfig {
                session_id: "sess-test".to_string(),
                generation: 1,
                host: "rdp.example".to_string(),
                port: 3389,
                username: "alice".to_string(),
                password: "secret".to_string(),
                desktop_width: 1280,
                desktop_height: 800,
                cert_store: RdpCertificateStore::new(None),
                frame_sink: Arc::new(NoopSink),
                event_sink: Arc::new(crate::session::pty::InMemoryEventSink::new()),
                on_closed: Arc::new(|_| {}),
                cancel_token: Arc::new(AtomicBool::new(false)),
            }
        }

        assert!(validate_config(&config()).is_ok());

        let mut bad = config();
        bad.host = "host name".to_string();
        assert!(validate_config(&bad).is_err());

        let mut bad = config();
        bad.desktop_width = 100;
        assert!(validate_config(&bad).is_err());

        let mut bad = config();
        bad.username = "   ".to_string();
        assert!(validate_config(&bad).is_err());
    }

    struct NoopSink;

    impl RdpFrameSink for NoopSink {
        fn send_frame(&self, _frame: &[u8]) -> Result<(), String> {
            Ok(())
        }
    }

    mod e2e {
        use super::*;
        use bytes::Bytes;
        use ironrdp_server::{
            BitmapUpdate, DesktopSize as ServerDesktopSize, DisplayUpdate, KeyboardEvent,
            MouseEvent, RdpServer, RdpServerDisplay, RdpServerDisplayUpdates,
            RdpServerInputHandler, ServerEvent,
        };
        use std::net::SocketAddr;
        use std::num::NonZeroU16;
        use std::sync::Mutex as StdMutex;
        use std::time::{Duration as StdDuration, Instant};

        const DESKTOP_WIDTH: u16 = 800;
        const DESKTOP_HEIGHT: u16 = 600;

        #[derive(Default)]
        struct FrameCollector {
            frames: StdMutex<Vec<Vec<u8>>>,
        }

        impl RdpFrameSink for FrameCollector {
            fn send_frame(&self, frame: &[u8]) -> Result<(), String> {
                self.frames
                    .lock()
                    .map_err(|_| "frame collector poisoned".to_string())?
                    .push(frame.to_vec());
                Ok(())
            }
        }

        struct OnceDisplay {
            update: Option<DisplayUpdate>,
        }

        #[async_trait::async_trait]
        impl RdpServerDisplay for OnceDisplay {
            async fn size(&mut self) -> ServerDesktopSize {
                ServerDesktopSize {
                    width: DESKTOP_WIDTH,
                    height: DESKTOP_HEIGHT,
                }
            }

            async fn updates(&mut self) -> anyhow::Result<Box<dyn RdpServerDisplayUpdates>> {
                Ok(Box::new(OnceUpdates {
                    update: self.update.take(),
                }))
            }
        }

        struct OnceUpdates {
            update: Option<DisplayUpdate>,
        }

        #[async_trait::async_trait]
        impl RdpServerDisplayUpdates for OnceUpdates {
            async fn next_update(&mut self) -> Option<DisplayUpdate> {
                match self.update.take() {
                    Some(update) => Some(update),
                    None => std::future::pending().await,
                }
            }
        }

        #[derive(Clone, Default)]
        struct RecordingInput {
            events: Arc<StdMutex<Vec<String>>>,
        }

        impl RdpServerInputHandler for RecordingInput {
            fn keyboard(&mut self, event: KeyboardEvent) {
                if let Ok(mut events) = self.events.lock() {
                    events.push(format!("{event:?}"));
                }
            }

            fn mouse(&mut self, event: MouseEvent) {
                if let Ok(mut events) = self.events.lock() {
                    events.push(format!("{event:?}"));
                }
            }
        }

        struct TestServer {
            port: u16,
            stop: tokio::sync::mpsc::UnboundedSender<ServerEvent>,
        }

        impl Drop for TestServer {
            fn drop(&mut self) {
                let _ = self
                    .stop
                    .send(ServerEvent::Quit("test finished".to_string()));
            }
        }

        fn test_pixels() -> Vec<u8> {
            vec![
                255, 0, 0, 255, // red
                0, 255, 0, 255, // green
                0, 0, 255, 255, // blue
                255, 255, 255, 255, // white
            ]
        }

        /// The same four pixels in wire order: RDP bitmap updates are BGRX.
        fn test_pixels_bgr() -> Vec<u8> {
            vec![
                0, 0, 255, 255, // red
                0, 255, 0, 255, // green
                255, 0, 0, 255, // blue
                255, 255, 255, 255, // white
            ]
        }

        async fn start_test_server(
            cert_der: &[u8],
            key_der: Vec<u8>,
            input: RecordingInput,
            display: OnceDisplay,
        ) -> TestServer {
            let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();

            let certificate =
                tokio_rustls::rustls::pki_types::CertificateDer::from(cert_der.to_vec());
            let key = tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(
                tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
            );
            let config = tokio_rustls::rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![certificate], key)
                .expect("server TLS config");
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

            use x509_cert::der::Decode as _;
            let parsed = x509_cert::Certificate::from_der(cert_der).expect("parse test cert");
            let public_key = parsed
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_bytes()
                .expect("certificate public key")
                .to_vec();

            let mut server = RdpServer::builder()
                .with_addr(SocketAddr::from(([127, 0, 0, 1], 0)))
                .with_hybrid(acceptor, public_key)
                .with_input_handler(input)
                .with_display_handler(display)
                .build();
            server.set_credentials(Some(ironrdp_server::Credentials {
                username: "alice".to_string(),
                password: "secret".to_string(),
                domain: None,
            }));

            let events = server.event_sender().clone();
            // The server core is not `Send`; keep it on the test's local set.
            tokio::task::spawn_local(async move {
                let _ = server.run().await;
            });

            let (tx, rx) = tokio::sync::oneshot::channel();
            events
                .send(ServerEvent::GetLocalAddr(tx))
                .expect("server event channel");
            let addr = rx
                .await
                .expect("server addr response")
                .expect("server addr");

            TestServer {
                port: addr.port(),
                stop: events,
            }
        }

        fn session_config(
            port: u16,
            store: RdpCertificateStore,
            sink: Arc<FrameCollector>,
            events: Arc<crate::session::pty::InMemoryEventSink>,
            cancel: Arc<AtomicBool>,
        ) -> RdpSessionConfig {
            RdpSessionConfig {
                session_id: "sess-rdp-e2e".to_string(),
                generation: 1,
                host: "127.0.0.1".to_string(),
                port,
                username: "alice".to_string(),
                password: "secret".to_string(),
                desktop_width: DESKTOP_WIDTH,
                desktop_height: DESKTOP_HEIGHT,
                cert_store: store,
                frame_sink: sink,
                event_sink: events,
                on_closed: Arc::new(|_| {}),
                cancel_token: cancel,
            }
        }

        #[tokio::test]
        async fn stalled_initial_negotiation_times_out_and_closes_the_socket() {
            use tokio::io::AsyncReadExt;

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let config = session_config(
                listener.local_addr().unwrap().port(),
                RdpCertificateStore::new(None),
                Arc::new(FrameCollector::default()),
                Arc::new(crate::session::pty::InMemoryEventSink::new()),
                Arc::new(AtomicBool::new(false)),
            );
            let server = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut received = Vec::new();
                stream.read_to_end(&mut received).await.unwrap();
                assert!(!received.is_empty(), "negotiation must have started");
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::join!(
                    establish_connection_with_timeout(&config, Duration::from_millis(350)),
                    server
                )
            })
            .await
            .expect("the stalling peer must observe the client socket close");
            assert!(matches!(result, Err(RdpStartError::Failed(error)) if error.contains("超时")));
        }

        async fn wait_for(mut predicate: impl FnMut() -> bool, what: &str) {
            let deadline = Instant::now() + StdDuration::from_secs(8);
            while Instant::now() < deadline {
                if predicate() {
                    return;
                }
                tokio::time::sleep(StdDuration::from_millis(20)).await;
            }
            panic!("timed out waiting for {what}");
        }

        fn test_certificate() -> (Vec<u8>, Vec<u8>) {
            let certified = rcgen::generate_simple_self_signed(vec![
                "localhost".to_string(),
                "127.0.0.1".to_string(),
            ])
            .expect("generate self-signed certificate");
            (
                certified.cert.der().as_ref().to_vec(),
                certified.key_pair.serialize_der(),
            )
        }

        #[tokio::test]
        async fn first_use_pin_then_nla_frame_and_input() {
            tokio::task::LocalSet::new()
                .run_until(first_use_pin_then_nla_frame_and_input_inner())
                .await;
        }

        async fn first_use_pin_then_nla_frame_and_input_inner() {
            let (cert_der, key_der) = test_certificate();
            let input = RecordingInput::default();
            let display = OnceDisplay {
                update: Some(DisplayUpdate::Bitmap(BitmapUpdate {
                    x: 0,
                    y: 0,
                    width: NonZeroU16::new(2).unwrap(),
                    height: NonZeroU16::new(2).unwrap(),
                    format: PixelFormat::BgrX32,
                    data: Bytes::from(test_pixels_bgr()),
                    stride: 8,
                })),
            };
            let server = start_test_server(&cert_der, key_der, input.clone(), display).await;

            let store = RdpCertificateStore::new(None);
            let sink = Arc::new(FrameCollector::default());
            let events = Arc::new(crate::session::pty::InMemoryEventSink::new());

            let error = open_rdp_session(session_config(
                server.port,
                store.clone(),
                sink.clone(),
                events.clone(),
                Arc::new(AtomicBool::new(false)),
            ))
            .await
            .expect_err("first use must not send credentials");

            let fingerprint = match error {
                RdpStartError::CertificateTrustRequired {
                    fingerprint,
                    host,
                    port,
                    ..
                } => {
                    assert_eq!(host, "127.0.0.1");
                    assert_eq!(port, server.port);
                    fingerprint
                }
                other => panic!("expected certificate trust requirement, got {other:?}"),
            };
            assert_eq!(
                fingerprint,
                crate::session::rdp_cert::sha256_hex(&cert_der),
                "the surfaced fingerprint must be the exact certificate hash"
            );

            store
                .trust("127.0.0.1", server.port, &fingerprint, None, None, 1)
                .expect("trust observed certificate");

            let handle = open_rdp_session(session_config(
                server.port,
                store,
                sink.clone(),
                events.clone(),
                Arc::new(AtomicBool::new(false)),
            ))
            .await
            .expect("pinned NLA connection");

            wait_for(
                || {
                    sink.frames
                        .lock()
                        .map(|frames| {
                            frames
                                .iter()
                                .any(|frame| frame.len() == RDP_FRAME_HEADER_LEN + 16)
                        })
                        .unwrap_or(false)
                },
                "first bitmap frame",
            )
            .await;

            let frame = sink
                .frames
                .lock()
                .expect("frame collector")
                .iter()
                .find(|frame| frame.len() == RDP_FRAME_HEADER_LEN + 16)
                .cloned()
                .expect("bitmap frame");

            let x = u16::from_le_bytes(frame[4..6].try_into().unwrap());
            let y = u16::from_le_bytes(frame[6..8].try_into().unwrap());
            let width = u16::from_le_bytes(frame[8..10].try_into().unwrap());
            let height = u16::from_le_bytes(frame[10..12].try_into().unwrap());
            let desktop_width = u16::from_le_bytes(frame[12..14].try_into().unwrap());
            let desktop_height = u16::from_le_bytes(frame[14..16].try_into().unwrap());
            assert_eq!((x, y, width, height), (0, 0, 2, 2));
            assert_eq!(
                (desktop_width, desktop_height),
                (DESKTOP_WIDTH, DESKTOP_HEIGHT)
            );
            assert_eq!(&frame[RDP_FRAME_HEADER_LEN..], &test_pixels()[..]);

            handle
                .send_input(RdpInputCommand::Key {
                    code: "KeyA".to_string(),
                    pressed: true,
                })
                .expect("send key");
            wait_for(
                || {
                    input
                        .events
                        .lock()
                        .map(|events| {
                            events.iter().any(|event| {
                                event.contains("code: 30") && event.contains("extended: false")
                            })
                        })
                        .unwrap_or(false)
                },
                "server key event",
            )
            .await;

            handle
                .send_input(RdpInputCommand::PointerMove { x: 10, y: 20 })
                .expect("send pointer move");
            wait_for(
                || {
                    input
                        .events
                        .lock()
                        .map(|events| events.iter().any(|event| event.contains("x: 10, y: 20")))
                        .unwrap_or(false)
                },
                "server pointer move",
            )
            .await;

            handle.close();
            wait_for(
                || {
                    events.state_events().iter().any(|event| {
                        event.state == TerminalLifecycleState::Disconnected
                            || event.state == TerminalLifecycleState::Error
                    })
                },
                "disconnect state",
            )
            .await;

            drop(server);
        }

        #[tokio::test]
        async fn changed_certificate_fails_before_authentication() {
            tokio::task::LocalSet::new()
                .run_until(changed_certificate_fails_before_authentication_inner())
                .await;
        }

        async fn changed_certificate_fails_before_authentication_inner() {
            let (cert_der, key_der) = test_certificate();
            let input = RecordingInput::default();
            let display = OnceDisplay {
                update: Some(DisplayUpdate::Bitmap(BitmapUpdate {
                    x: 0,
                    y: 0,
                    width: NonZeroU16::new(1).unwrap(),
                    height: NonZeroU16::new(1).unwrap(),
                    format: PixelFormat::RgbA32,
                    data: Bytes::from(vec![1u8, 2, 3, 255]),
                    stride: 4,
                })),
            };
            let server = start_test_server(&cert_der, key_der, input.clone(), display).await;

            let store = RdpCertificateStore::new(None);
            let wrong = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
            store
                .trust("127.0.0.1", server.port, wrong, None, None, 1)
                .expect("preload wrong pin");

            let error = open_rdp_session(session_config(
                server.port,
                store,
                Arc::new(FrameCollector::default()),
                Arc::new(crate::session::pty::InMemoryEventSink::new()),
                Arc::new(AtomicBool::new(false)),
            ))
            .await
            .expect_err("pin mismatch must fail closed");

            match error {
                RdpStartError::CertificateChanged {
                    expected_fingerprint,
                    actual_fingerprint,
                    ..
                } => {
                    assert_eq!(expected_fingerprint, wrong);
                    assert_eq!(
                        actual_fingerprint,
                        crate::session::rdp_cert::sha256_hex(&cert_der)
                    );
                }
                other => panic!("expected certificate change rejection, got {other:?}"),
            }

            assert!(
                input
                    .events
                    .lock()
                    .map(|events| events.is_empty())
                    .unwrap_or(false),
                "no input may reach the server before the certificate is trusted"
            );

            drop(server);
        }
    }
}
