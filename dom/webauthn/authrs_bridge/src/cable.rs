/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

use authenticator::{
    authenticatorservice::{RegisterArgs, SignArgs},
    crypto::{PinUvAuthToken, SharedSecret},
    ctap2::{
        commands::{client_pin::PinUvAuthTokenPermission, RequestCtap1, RequestCtap2},
        register, sign,
    },
    errors::{AuthenticatorError, HIDError},
    statecallback::StateCallback,
    AuthenticatorInfo, BlinkResult, CtapVersionSupport, FidoDevice, FidoDeviceIO, FidoProtocol,
    Pin, SignResult, StatusUpdate,
};
use moz_task::{RunnableBuilder, ThreadPtrHolder};
use noise::{discovery::InitiatorSession, CtapCableInitiatorHandshake};
use nserror::{
    nsresult, NS_ERROR_DOM_INVALID_STATE_ERR, NS_ERROR_FAILURE, NS_ERROR_INVALID_ARG, NS_OK,
};
use nsstring::{nsACString, nsCString, nsString};
use serde::{
    de::{Error, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use serde_bytes::ByteBuf;
use serde_cbor_2::{from_slice, Value};
use serde_json::json;
use std::{
    fmt::{self, Debug, Write},
    io::ErrorKind,
    sync::{
        mpsc::{channel, Receiver, Sender},
        Arc, Mutex, MutexGuard,
    },
    time::Duration,
};
use thin_vec::ThinVec;
use xpcom::{
    components::{CtapBleManager, CtapCableWebSocket},
    interfaces::{
        nsICtapBleCentral, nsICtapBleCentralEventCallback, nsICtapBleManager,
        nsICtapCableInitiatorHandshake, nsICtapCableWebSocket, nsICtapCableWebSocketCallback,
        nsICtapCableWebSocketChannel,
    },
    nsID, xpcom, xpcom_method, RefPtr, XpCom,
};

use crate::{notify_observers, AuthrsService, PromptTarget, RegisterResult};

type Result<T = (), E = nsresult> = std::result::Result<T, E>;

/// Pre-standard caBLE service UUID, used by older devices.
const GOOGLE_CABLE_SERVICE: u16 = 0xfde2;
/// CTAP 2.3 caBLE service UUID.
const FIDO_CABLE_SERVICE: u16 = 0xfff9;

const GOOGLE_CABLE_UUID: nsID = uuid_from_u16(GOOGLE_CABLE_SERVICE);
const FIDO_CABLE_UUID: nsID = uuid_from_u16(FIDO_CABLE_SERVICE);

/// Convert a 16-bit short BLE UUID into a full-length [`nsID`].
///
/// Reference: [Bluetooth Core Specification 6.0, Volume 3, Part B, Section 2.5.1 (UUID)][0].
///
/// [0]: https://www.bluetooth.com/wp-content/uploads/Files/Specification/HTML/Core-60/out/en/host/service-discovery-protocol--sdp--specification.html#UUID-5f7f2ee0-5e87-0c77-417f-fd7aac61f6f5
const fn uuid_from_u16(short: u16) -> nsID {
    nsID(
        short as u32,
        0,
        0x1000,
        [0x80, 0x00, 0x00, 0x80, 0x5f, 0x9b, 0x34, 0xfb],
    )
}

/// Message for `WebAuthnHybridHelper.sys.mjs`, for handling the CTAP caBLE/Hybrid transport.
#[derive(Serialize)]
pub struct BrowserHybridCommand<'a> {
    command: BrowserHybridCommandType<'a>,
    tid: u64,
    origin: Option<&'a str>,
    #[serde(rename = "browsingContextId")]
    browsing_context_id: Option<u64>,
}

/// Commands for `WebAuthnHybridHelper.sys.mjs`, for handling the CTAP caBLE/Hybrid transport.
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum BrowserHybridCommandType<'a> {
    ShowQrCode { qr: String, request_type: &'a str },
    WaitingForAuthenticator,
    Dismiss,
}

/// Send a hybrid control command to the browser.
pub fn send_hybrid_command(
    command: BrowserHybridCommandType,
    tid: u64,
    origin: Option<&str>,
    browsing_context_id: Option<u64>,
) -> Result<(), nsresult> {
    let msg = BrowserHybridCommand {
        command,
        tid,
        origin,
        browsing_context_id,
    };

    let mut json = nsString::new();
    write!(json, "{}", json!(&msg)).or(Err(NS_ERROR_FAILURE))?;
    notify_observers(PromptTarget::Hybrid, json)
}

fn get_central() -> Result<RefPtr<nsICtapBleCentral>> {
    let manager = CtapBleManager::service::<nsICtapBleManager>()?;
    let mut centrals = ThinVec::new();
    unsafe { manager.GetCentrals(&mut centrals) }.to_result()?;

    if centrals.len() != 1 {
        error!("Expected 1 central, got {}", centrals.len());
        return Err(NS_ERROR_FAILURE);
    }

    let Some(central) = centrals[0].clone() else {
        error!("Central contained None?");
        return Err(NS_ERROR_FAILURE);
    };

    Ok(central)
}

pub(crate) struct CableTokenManager {
    pub(crate) central: Option<RefPtr<nsICtapBleCentral>>,
    pending_session: Option<PendingSession>,
}

pub struct PendingSession {
    discovery: InitiatorSession,
    status: Sender<StatusUpdate>,
    ceremony: Ceremony,
    tid: u64,
    browsing_context_id: u64,
}

pub enum Ceremony {
    Register {
        args: RegisterArgs,
        callback: StateCallback<authenticator::Result<RegisterResult>>,
    },
    Sign {
        args: SignArgs,
        callback: StateCallback<authenticator::Result<SignResult>>,
    },
}

impl Ceremony {
    /// Send an error to the callback handler.
    pub fn send_error(&self, error: AuthenticatorError) {
        match self {
            Self::Register { callback, .. } => {
                callback.call(Err(error));
            }
            Self::Sign { callback, .. } => {
                callback.call(Err(error));
            }
        }
    }
}

// /// Insert a dummy advertisement for testing.
// fn insert_fake_advert(interface: RefPtr<nsICtapBleCentral>) -> Result {
//     let peripheral_id = thin_vec![0xab, 0x12];
//     let service_id = nsID(
//         0xfff9,
//         0,
//         0x1000,
//         [0x80, 0x00, 0x00, 0x80, 0x5f, 0x9b, 0x34, 0xfb],
//     );
//     let data = thin_vec![
//         0xa1, 0x73, 0xa4, 0x06, 0x8d, 0xab, 0x49, 0x8d, 0xc9, 0x6b, 0xe2, 0x80, 0xf2, 0x32, 0x07,
//         0x07, 0x9c, 0xa9, 0x21, 0x0d
//     ];

//     let main_thread = get_main_thread()?;
//     let interface = ThreadBoundRefPtr::new(interface);

//     RunnableBuilder::new("AuthrsService::insert_fake_advert", move || {
//         unsafe {
//             interface
//                 .get_ref()
//                 .expect("nsICtapBleCentral for fake advert")
//                 .InsertMockServiceDataAdvert(&peripheral_id, &service_id, &data)
//         }
//         .to_result()
//         .unwrap();
//     })
//     .dispatch(main_thread.coerce())
// }

impl CableTokenManager {
    pub fn new() -> Result<Self> {
        Ok(CableTokenManager {
            central: None,
            pending_session: None,
        })
    }

    fn start_scanning(&mut self, service: &AuthrsService, timeout: u32) -> Result {
        let central = get_central()?;
        let interface = service
            .query_interface::<nsICtapBleCentralEventCallback>()
            .ok_or(NS_ERROR_FAILURE)?;

        unsafe { central.StartScan(timeout, &*interface) }.to_result()?;
        // insert_fake_advert(central.clone())?;
        self.central = Some(central);
        Ok(())
    }

    fn stop_scanning(&mut self) -> Result {
        let Some(central) = self.central.take() else {
            return Ok(());
        };

        unsafe { central.StopScan() }.to_result()
    }

    pub fn register(
        &mut self,
        service: &AuthrsService,
        timeout: u32,
        mut args: RegisterArgs,
        tid: u64,
        browsing_context_id: u64,
        status: Sender<StatusUpdate>,
        callback: StateCallback<authenticator::Result<RegisterResult>>,
    ) -> Result {
        // Disable features that won't work with caBLE authenticators.
        args.disable_preflight_filter_ctap2 = true;
        args.extensions.app_id = None;

        let mut discovery = noise::discovery::InitiatorSession::new()?;
        discovery.request_type = "mc".to_string();

        send_hybrid_command(
            BrowserHybridCommandType::ShowQrCode {
                qr: discovery.qr_url()?,
                request_type: "mc",
            },
            tid,
            Some(&args.origin),
            Some(browsing_context_id),
        )?;

        self.start_scanning(service, timeout)?;

        self.pending_session = Some(PendingSession {
            discovery,
            status,
            // ws,
            ceremony: Ceremony::Register { args, callback },
            tid,
            browsing_context_id,
        });

        Ok(())
    }

    pub fn sign(
        &mut self,
        service: &AuthrsService,
        timeout: u32,
        mut args: SignArgs,
        tid: u64,
        browsing_context_id: u64,
        status: Sender<StatusUpdate>,
        callback: StateCallback<authenticator::Result<SignResult>>,
    ) -> Result {
        // Disable features that won't work with caBLE authenticators.
        args.disable_preflight_filter_ctap2 = true;
        args.extensions.app_id = None;

        let mut discovery = noise::discovery::InitiatorSession::new()?;
        discovery.request_type = "ga".to_string();

        send_hybrid_command(
            BrowserHybridCommandType::ShowQrCode {
                qr: discovery.qr_url()?,
                request_type: "ga",
            },
            tid,
            Some(&args.origin),
            Some(browsing_context_id),
        )?;

        self.start_scanning(service, timeout)?;

        self.pending_session = Some(PendingSession {
            discovery,
            status,
            // ws,
            ceremony: Ceremony::Sign { args, callback },
            tid,
            browsing_context_id,
        });

        Ok(())
    }

    /// Handle a BLE service data advertisement.
    pub fn service_data_advert(
        &mut self,
        peripheral_id: &ThinVec<u8>,
        service_id: &nsID,
        data: &ThinVec<u8>,
    ) -> Result<bool> {
        info!("service_data_advert: {peripheral_id:?}, {service_id:?}, {data:?}");
        let Some(pending_session) = &mut self.pending_session else {
            warn!("No pending caBLE session available!");
            return Err(NS_ERROR_DOM_INVALID_STATE_ERR);
        };

        let service_id = service_id.clone();
        if GOOGLE_CABLE_UUID != service_id && FIDO_CABLE_UUID != service_id {
            // Not for us.
            return Ok(false);
        }

        if data.len() < 20 {
            warn!("caBLE advertisement too short: {data:?}");
            return Ok(false);
        }

        let Ok(encrypted_eid) = &data[..20].try_into() else {
            warn!("caBLE advertisement wrong length: {data:?}");
            return Ok(false);
        };

        if pending_session.discovery.found_authenticator() {
            warn!("Already found a matching authenticator");
        }

        let success = pending_session
            .discovery
            .try_decrypt_eid(encrypted_eid, None);
        if !success {
            return Ok(false);
        }

        info!("Connecting to WebSocket...");
        let pending_session = self.pending_session.take().unwrap();
        let _ = send_hybrid_command(
            BrowserHybridCommandType::WaitingForAuthenticator,
            pending_session.tid,
            None,
            Some(pending_session.browsing_context_id),
        );

        CableDevice::new(pending_session).inspect_err(|e| {
            error!("WebSockets failure: {e:?}");
        })?;

        Ok(true)
    }

    pub fn state_update(&mut self, state: u8) -> Result {
        info!("state_update: {state}");
        // match state {
        //     nsICtapCableWebSocketChannel::STATUS_UNKNOWN => (),
        //     nsICtapCableWebSocketChannel::STATUS_CONNECTING_TO_TUNNEL_SERVER => {
        //     }
        //     _ => (),
        // }

        Ok(())
    }

    pub fn stopped(&mut self) -> Result {
        warn!("stopped not implemented");

        Ok(())
    }
}

/// The post-handshake message from the CMHD (authenticator).
///
/// Reference: <https://fidoalliance.org/specs/hybrid/proximity-exchange-protocol-v1.0-wd-20260717.html#sctn-qr-initiated:~:text=The%20first%20message%20from%20the%20CMHD%20is%20the%20%E2%80%9Cpost%20handshake%E2%80%9D%20message%2E>
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PostHandshakeMessage {
    /// `0x01`: CTAP2 `authenticatorGetInfo` response, encoded as bytes.
    pub auth_info: AuthenticatorInfo,
    pub supported_features: Option<Vec<String>>,
}

impl<'de> Deserialize<'de> for PostHandshakeMessage {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct PostHandshakeMessageVisitor;

        impl<'de> Visitor<'de> for PostHandshakeMessageVisitor {
            type Value = PostHandshakeMessage;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a post-handshake message")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut padding = false;
                let mut auth_info_bytes: Option<ByteBuf> = None;
                let mut supported_features = None;

                while let Some(key) = map.next_key()? {
                    match key {
                        // padding
                        0x00 => {
                            if padding {
                                return Err(M::Error::duplicate_field("padding"));
                            }

                            let _: Value = map.next_value()?;
                            padding = true;
                        }

                        0x01 => {
                            if auth_info_bytes.is_some() {
                                return Err(M::Error::duplicate_field("getInfo"));
                            }

                            auth_info_bytes = Some(map.next_value()?);
                        }

                        // 0x02: (optional) reserved
                        0x03 => {
                            if supported_features.is_some() {
                                return Err(M::Error::duplicate_field("supportedFeatures"));
                            }

                            supported_features = Some(map.next_value()?);
                        }

                        _ => {
                            warn!("Unhandled PostHandshakeMessage key: {key}");
                            let _: Value = map.next_value()?;
                        }
                    }
                }

                let Some(auth_info_bytes) = auth_info_bytes else {
                    return Err(M::Error::missing_field("getInfo"));
                };

                let auth_info = from_slice(&auth_info_bytes).map_err(M::Error::custom)?;

                Ok(PostHandshakeMessage {
                    auth_info,
                    supported_features,
                })
            }
        }

        deserializer.deserialize_bytes(PostHandshakeMessageVisitor)
    }
}

#[xpcom(implement(nsICtapCableWebSocketCallback), atomic)]
pub struct CableDevice {
    inner: Arc<Mutex<CableDeviceInner>>,

    /// Sink for messages sent by the authenticator to the initiator.
    recv_sink: Sender<Vec<u8>>,
}

struct CableDeviceInner {
    authenticator_info: Option<AuthenticatorInfo>,
    handshake_hash: Vec<u8>,
    /// WebSocket channel for sending messages to the authenticator.
    channel: Option<RefPtr<ThreadPtrHolder<nsICtapCableWebSocketChannel>>>,
    /// Source of messages sent by the authenticator to the initiator.
    recv_queue: Receiver<Vec<u8>>,
    status: Option<Sender<StatusUpdate>>,
    ceremony: Option<Ceremony>,
}

// impl<T: CableIO> From<T> for CableDevice<T> {
//     fn from(channel: T) -> Self {
//         Self {
//             authenticator_info: None,
//             channel,
//         }
//     }
// }

fn execute_on_thread<F, T>(
    name: &'static str,
    ptr: RefPtr<ThreadPtrHolder<T>>,
    function: F,
) -> Result
where
    F: FnOnce(&T) + Send + 'static,
    T: XpCom,
{
    let thread = RefPtr::new(ptr.owning_thread());
    RunnableBuilder::new(name, move || {
        let Some(ptr) = ptr.get() else {
            error!("wrong thread for function: {name:?}");
            return;
        };

        function(ptr);
    })
    .dispatch(&thread)
}

impl CableDevice {
    pub fn new(pending_session: PendingSession) -> Result {
        let (tx, rx) = channel();

        let ws: RefPtr<nsICtapCableWebSocket> = CtapCableWebSocket::create().inspect_err(|e| {
            pending_session
                .ceremony
                .send_error(AuthenticatorError::Custom(format!(
                    "could not create CtapCableWebSocket: {e:?}"
                )));
        })?;

        let inner = CableDeviceInner {
            authenticator_info: None,
            handshake_hash: Vec::new(),
            channel: None,
            recv_queue: rx,
            status: Some(pending_session.status),
            ceremony: Some(pending_session.ceremony),
        };

        let websocket_url = nsCString::from(pending_session.discovery.websocket_url());

        let handshake: RefPtr<CtapCableInitiatorHandshake> =
            pending_session.discovery.as_handshake()?.into();
        let handshake_intf = handshake
            .query_interface::<nsICtapCableInitiatorHandshake>()
            .ok_or(NS_ERROR_FAILURE)?;

        let device = CableDevice::allocate(InitCableDevice {
            inner: Arc::new(Mutex::new(inner)),
            recv_sink: tx,
        });

        let cb_intf = device
            .query_interface::<nsICtapCableWebSocketCallback>()
            .ok_or(NS_ERROR_FAILURE)?;

        // let guard = device.inner.lock().unwrap();

        unsafe { ws.ConnectToAuthenticator(&*handshake_intf, &*websocket_url, &*cb_intf) }
            .to_result()
    }

    fn get_self(&self) -> Result<MutexGuard<'_, CableDeviceInner>> {
        self.inner.lock().map_err(|_| NS_ERROR_FAILURE)
    }

    // nsICtapCableWebSocketCallback
    xpcom_method!(status_update => StatusUpdate(status: u32));
    fn status_update(&self, status: u32) -> Result {
        info!("status_update: {status}");
        Ok(())
    }

    xpcom_method!(reject => Reject(error: nsresult));
    fn reject(&self, error: nsresult) -> Result {
        info!("reject: {error:?}");
        Ok(())
    }

    xpcom_method!(handshake_complete => HandshakeComplete(
        aPostHandshakeMessage: *const nsACString,
        aHandshakeHash: *const nsACString,
        aChannel: *const nsICtapCableWebSocketChannel
    ));
    fn handshake_complete(
        &self,
        post_handshake_message: &nsACString,
        handshake_hash: &nsACString,
        channel: &nsICtapCableWebSocketChannel,
    ) -> Result {
        info!("handshake_complete: {post_handshake_message:?}");
        info!("             (hex): {}", noise::hex(post_handshake_message));

        let mut guard = self.get_self()?;
        let post_handshake_message: PostHandshakeMessage = from_slice(post_handshake_message)
            .map_err(|e| {
                error!("deserialize failed: {e:?}");
                NS_ERROR_INVALID_ARG
            })?;

        info!("Post-handshake message: {post_handshake_message:?}");
        let ceremony = guard
            .ceremony
            .take()
            .ok_or(NS_ERROR_DOM_INVALID_STATE_ERR)?;
        let status = guard.status.take().ok_or(NS_ERROR_DOM_INVALID_STATE_ERR)?;

        guard.set_authenticator_info(post_handshake_message.auth_info);
        guard.handshake_hash = handshake_hash.to_vec();
        guard.channel = Some(ThreadPtrHolder::new(
            c"AuthrsService::CableDevice::channel",
            RefPtr::new(channel),
        )?);

        drop(guard);

        // nsICtapCableWebSocket calls us from the main thread, because JavaScript can only run
        // from the main thread. `register` and `sign` expect to be able to get more events from
        // the WebSocket, so we need to move off of it ASAP.
        let this: Arc<Mutex<CableDeviceInner>> = self.inner.clone();
        moz_task::dispatch_background_task(
            "AuthrsService::CableDevice::handshake_complete",
            move || {
                let mut guard = match this.lock() {
                    Ok(guard) => guard,
                    Err(_) => {
                        error!("CableDevice lock failed");
                        ceremony.send_error(AuthenticatorError::InternalError(
                            "CableDevice lock failed".to_string(),
                        ));
                        return;
                    }
                };

                let ok = match ceremony {
                    Ceremony::Register { args, callback } => {
                        guard.register(args, status, callback, &|| true)
                    }

                    Ceremony::Sign { args, callback } => {
                        guard.sign(args, status, callback, &|| true)
                    }
                };

                info!("ceremony result: {ok:?}");
                guard.close();
            },
        )?;

        Ok(())
    }

    xpcom_method!(cable_message => CableMessage(aMessage: *const nsACString));
    fn cable_message(&self, message: &nsACString) -> Result {
        info!("cable_message: {message:?}");
        info!("        (hex): {}", noise::hex(message));
        self.recv_sink.send(message.to_vec()).map_err(|e| {
            error!("failed to push message: {:?}", e.0);
            NS_ERROR_FAILURE
        })
    }
}

impl CableDeviceInner {
    pub fn register(
        &mut self,
        args: RegisterArgs,
        status: Sender<StatusUpdate>,
        callback: StateCallback<authenticator::Result<RegisterResult>>,
        alive: &dyn Fn() -> bool,
    ) -> bool {
        register(self, args, status, callback, alive)
    }

    pub fn sign(
        &mut self,
        args: SignArgs,
        status: Sender<StatusUpdate>,
        callback: StateCallback<authenticator::Result<SignResult>>,
        alive: &dyn Fn() -> bool,
    ) -> bool {
        sign(self, args, status, callback, alive)
    }

    /// Send a message to a caBLE authenticator on the main thread.
    ///
    /// This blocks.
    fn write(&self, buf: nsCString) -> Result {
        info!("spawning caBLE write");
        let (tx, rx) = channel();
        let channel = self.channel.clone().ok_or(NS_ERROR_DOM_INVALID_STATE_ERR)?;
        execute_on_thread(
            "AuthrsService::CableDeviceInner::write",
            channel,
            move |channel| {
                info!("writer thread: {}", noise::hex(&buf));
                let r = unsafe { channel.Write(&*buf) }.to_result();
                let _ = tx.send(r);
            },
        )?;
        rx.recv().map_err(|_| NS_ERROR_FAILURE)?.inspect_err(|e| {
            error!("caBLE write error: {e:?}");
        })
    }

    /// Shutdown a connection to a caBLE authenticator on the main thread.
    ///
    /// This blocks.
    fn close(&mut self) {
        info!("spawning caBLE close");
        let (tx, rx) = channel();
        let Some(channel) = self.channel.take() else {
            warn!("Tried to close a dead caBLE channel");
            return;
        };
        if let Err(e) = execute_on_thread(
            "AuthrsService::CableDeviceInner::close",
            channel,
            move |channel| {
                info!("Shutting down caBLE channel");

                let shutdown_cmd = nsCString::from(b"\0".as_slice());
                if let Err(e) = unsafe { channel.Write(&*shutdown_cmd) }.to_result() {
                    error!("Error sending caBLE shutdown command: {e:?}");
                }

                let r = unsafe { channel.Close() }.to_result();
                let _ = tx.send(r);
            },
        ) {
            error!("caBLE close executor failed: {e:?}");
            return;
        };

        if let Err(e) = rx.recv().map_err(|_| NS_ERROR_FAILURE).flatten() {
            error!("caBLE close error: {e:?}");
        }
    }
}

impl Debug for CableDeviceInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CableDeviceInner")
            .field("authenticator_info", &self.authenticator_info)
            .finish()
    }
}

impl FidoDevice for CableDeviceInner {
    fn pre_init(&mut self) -> Result<(), HIDError> {
        Ok(())
    }

    fn init(&mut self) -> Result<(), HIDError> {
        Ok(())
    }

    fn initialized(&self) -> bool {
        self.authenticator_info.is_some()
    }

    fn is_u2f(&mut self) -> bool {
        true
    }

    fn should_try_ctap2(&self) -> bool {
        true
    }

    fn get_authenticator_info(&self) -> Option<&AuthenticatorInfo> {
        self.authenticator_info.as_ref()
    }

    fn set_authenticator_info(&mut self, authenticator_info: AuthenticatorInfo) {
        self.authenticator_info = Some(authenticator_info);
    }

    fn get_protocol(&self) -> FidoProtocol {
        FidoProtocol::CTAP2
    }

    fn downgrade_to_ctap1(&mut self) -> Result<(), HIDError> {
        Err(HIDError::UnexpectedVersion)
    }

    fn get_shared_secret(&self) -> Option<&SharedSecret> {
        None
    }

    fn set_shared_secret(&mut self, _secret: SharedSecret) {}

    fn block_and_blink(
        &mut self,
        _keep_alive: &dyn Fn() -> bool,
        _status: Option<&Sender<StatusUpdate>>,
    ) -> BlinkResult {
        // caBLE is implicitly selected
        BlinkResult::DeviceSelected
    }

    fn establish_shared_secret(
        &mut self,
        _alive: &dyn Fn() -> bool,
    ) -> Result<SharedSecret, HIDError> {
        Err(HIDError::UnsupportedCommand)
    }

    fn get_pin_token(
        &mut self,
        _pin: &Option<Pin>,
        _alive: &dyn Fn() -> bool,
    ) -> Result<PinUvAuthToken, HIDError> {
        Err(HIDError::UnsupportedCommand)
    }

    fn get_pin_uv_auth_token_using_pin_with_permissions(
        &mut self,
        _pin: &Option<Pin>,
        _permission: PinUvAuthTokenPermission,
        _rp_id: Option<&String>,
        _alive: &dyn Fn() -> bool,
    ) -> Result<PinUvAuthToken, HIDError> {
        Err(HIDError::UnsupportedCommand)
    }

    fn get_pin_uv_auth_token_using_uv_with_permissions(
        &mut self,
        _permission: PinUvAuthTokenPermission,
        _rp_id: Option<&String>,
        _alive: &dyn Fn() -> bool,
    ) -> Result<PinUvAuthToken, HIDError> {
        Err(HIDError::UnsupportedCommand)
    }
    
    fn get_ctap2_failed(&self) -> bool {
        false
    }
    
    fn set_ctap2_failed(&mut self) -> Result<(), HIDError> {
        Err(HIDError::UnexpectedVersion)
    }
}

impl FidoDeviceIO for CableDeviceInner {
    fn send_msg_cancellable<Out, Req: RequestCtap1<Output = Out> + RequestCtap2<Output = Out>>(
        &mut self,
        msg: &Req,
        keep_alive: &dyn Fn() -> bool,
        status: Option<&Sender<StatusUpdate>>,
    ) -> Result<Out, HIDError> {
        self.send_cbor_cancellable(msg, keep_alive, status)
    }

    fn send_cbor_cancellable<Req: RequestCtap2>(
        &mut self,
        msg: &Req,
        keep_alive: &dyn Fn() -> bool,
        _status: Option<&Sender<StatusUpdate>>,
    ) -> Result<Req::Output, HIDError> {
        let mut req_cbor = msg.wire_format()?;
        let mut req = Vec::with_capacity(req_cbor.len() + 2);
        req.push(/* typeCTAP */ 1);
        req.push(msg.command() as u8);
        req.append(&mut req_cbor);

        let req = nsCString::from(req);

        self.write(req).map_err(|e| {
            error!("caBLE write error: {e:?}");
            HIDError::DeviceError
        })?;

        while keep_alive() {
            let Ok(resp_cbor) = self.recv_queue.recv_timeout(Duration::from_millis(500)) else {
                // recv timeout
                continue;
            };

            if resp_cbor.is_empty() {
                error!("empty response from authenticator");
                return Err(HIDError::DeviceError);
            }

            let msg_type = resp_cbor[0];
            match msg_type {
                0 => {
                    // Shutdown; authenticator shouldn't send these:
                    // "A shutdown message may only be sent by the client platform to the CMHD."
                    info!("caBLE authenticator requested shutdown");
                    return Err(HIDError::IO(None, ErrorKind::ConnectionReset.into()));
                }

                1 => {
                    // CBOR
                    return msg.handle_response_ctap2(self, &resp_cbor[1..]);
                }

                2 => {
                    // Linking info, ignore
                    info!("caBLE authenticator sent linking info");
                }

                t => {
                    info!("caBLE authenticator sent unknown command: {t:02x?}");
                }
            }
        }

        Err(HIDError::DeviceError)
    }

    fn send_ctap1_cancellable<Req: RequestCtap1>(
        &mut self,
        _msg: &Req,
        _keep_alive: &dyn Fn() -> bool,
        _status: Option<&Sender<StatusUpdate>>,
    ) -> Result<Req::Output, HIDError> {
        Err(HIDError::UnexpectedVersion)
    }
}

impl CtapVersionSupport for CableDeviceInner {
    fn supports_ctap1(&self) -> bool {
        false
    }

    fn supports_ctap2(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod test {
    use super::{PostHandshakeMessage, FIDO_CABLE_UUID, GOOGLE_CABLE_UUID};
    use authenticator::{
        ctap2::{
            attestation::AAGuid,
            commands::get_info::{AuthenticatorOptions, AuthenticatorVersion},
        },
        AuthenticatorInfo,
    };
    use serde_cbor_2::from_slice;

    #[test]
    fn uuid() {
        assert_eq!(
            FIDO_CABLE_UUID.to_string(),
            "0000fff9-0000-1000-8000-00805f9b34fb"
        );
        assert_eq!(
            GOOGLE_CABLE_UUID.to_string(),
            "0000fde2-0000-1000-8000-00805f9b34fb"
        );
    }

    #[test]
    fn android_gms_phm() {
        let phm = [
            0xa2, 0x01, 0x58, 0x53, 0xa5, 0x01, 0x82, 0x68, 0x46, 0x49, 0x44, 0x4f, 0x5f, 0x32,
            0x5f, 0x30, 0x68, 0x46, 0x49, 0x44, 0x4f, 0x5f, 0x32, 0x5f, 0x31, 0x02, 0x81, 0x63,
            0x70, 0x72, 0x66, 0x03, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xa4, 0x62, 0x72, 0x6b, 0xf5, 0x62,
            0x75, 0x70, 0xf5, 0x62, 0x75, 0x76, 0xf5, 0x64, 0x70, 0x6c, 0x61, 0x74, 0xf4, 0x09,
            0x82, 0x68, 0x69, 0x6e, 0x74, 0x65, 0x72, 0x6e, 0x61, 0x6c, 0x66, 0x68, 0x79, 0x62,
            0x72, 0x69, 0x64, 0x03, 0x82, 0x62, 0x64, 0x63, 0x64, 0x63, 0x74, 0x61, 0x70,
        ];
        let phm: PostHandshakeMessage = from_slice(&phm).expect("parse Android GMS PHM");
        /*
           dc, ctap
           1: ["FIDO_2_0", "FIDO_2_1"],
           2: ["prf"],
           3: h'00000000000000000000000000000000',
           4: {
               "rk": true,
               "up": true,
               "uv": true,
               "plat": false,
           },
           9: ["internal", "hybrid"],
        */

        assert_eq!(
            phm,
            PostHandshakeMessage {
                auth_info: AuthenticatorInfo {
                    versions: vec![
                        AuthenticatorVersion::FIDO_2_0,
                        AuthenticatorVersion::FIDO_2_1
                    ],
                    extensions: vec!["prf".to_string()],
                    aaguid: AAGuid([0x0; 16]),
                    options: AuthenticatorOptions {
                        resident_key: true,
                        user_presence: true,
                        user_verification: Some(true),
                        platform_device: false,
                        ..Default::default()
                    },
                    transports: Some(vec!["internal".to_string(), "hybrid".to_string()]),
                    ..Default::default()
                },
                supported_features: Some(vec!["dc".to_string(), "ctap".to_string()]),
            }
        );
    }

    #[test]
    fn ios27_phm() {
        let phm = [
            0xa2, 0x01, 0x58, 0x61, 0xa5, 0x01, 0x82, 0x68, 0x46, 0x49, 0x44, 0x4f, 0x5f, 0x32,
            0x5f, 0x30, 0x68, 0x46, 0x49, 0x44, 0x4f, 0x5f, 0x32, 0x5f, 0x31, 0x02, 0x82, 0x69,
            0x6c, 0x61, 0x72, 0x67, 0x65, 0x42, 0x6c, 0x6f, 0x62, 0x63, 0x70, 0x72, 0x66, 0x03,
            0x50, 0xf2, 0x4a, 0x8e, 0x70, 0xd0, 0xd3, 0xf8, 0x2c, 0x29, 0x37, 0x32, 0x52, 0x3c,
            0xc4, 0xde, 0x5a, 0x04, 0xa3, 0x62, 0x72, 0x6b, 0xf5, 0x62, 0x75, 0x76, 0xf5, 0x6c,
            0x6a, 0x73, 0x6f, 0x6e, 0x4d, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, 0x73, 0xf5, 0x09,
            0x82, 0x68, 0x69, 0x6e, 0x74, 0x65, 0x72, 0x6e, 0x61, 0x6c, 0x66, 0x68, 0x79, 0x62,
            0x72, 0x69, 0x64, 0x03, 0x82, 0x64, 0x63, 0x74, 0x61, 0x70, 0x62, 0x64, 0x63,
        ];
        let phm: PostHandshakeMessage = from_slice(&phm).expect("parse iOS 27 PHM");
        /*
           ctap, dc
           1: ["FIDO_2_0", "FIDO_2_1"],
           2: ["largeBlob", "prf"],
           3: h'f24a8e70d0d3f82c293732523cc4de5a',
           4: {
               "rk": true,
               "uv": true,
               "jsonMessages": true,
           },
           9: ["internal", "hybrid"],
        */

        assert_eq!(
            phm,
            PostHandshakeMessage {
                auth_info: AuthenticatorInfo {
                    versions: vec![
                        AuthenticatorVersion::FIDO_2_0,
                        AuthenticatorVersion::FIDO_2_1
                    ],
                    extensions: vec!["largeBlob".to_string(), "prf".to_string()],
                    aaguid: AAGuid([
                        0xf2, 0x4a, 0x8e, 0x70, 0xd0, 0xd3, 0xf8, 0x2c, 0x29, 0x37, 0x32, 0x52,
                        0x3c, 0xc4, 0xde, 0x5a
                    ]),
                    options: AuthenticatorOptions {
                        resident_key: true,
                        user_verification: Some(true),
                        // jsonMessages
                        ..Default::default()
                    },
                    transports: Some(vec!["internal".to_string(), "hybrid".to_string()]),
                    ..Default::default()
                },
                supported_features: Some(vec!["ctap".to_string(), "dc".to_string()]),
            }
        );
    }
}
