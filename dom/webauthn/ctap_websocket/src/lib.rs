/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

//! `nsICtapCableWebSocket` implementation

#[macro_use]
extern crate xpcom;
// mod error;

// pub use crate::error::Error;
pub type Result<T = ()> = std::result::Result<T, nserror::nsresult>;

use std::ptr;

use log::*;
use nserror::{NS_ERROR_FAILURE, NS_ERROR_INVALID_ARG, NS_ERROR_NOT_IMPLEMENTED, NS_OK, nsresult};
use nsstring::{nsACString, nsCString};
use xpcom::{
    RefPtr,
    components::{IO, ScriptSecurityManager},
    getter_addrefs,
    interfaces::{
        nsIContentPolicy, nsICtapCableInitiatorHandshake, nsICtapCableWebSocketCallback,
        nsIIOService, nsILoadInfo, nsIPrincipal, nsIScriptSecurityManager, nsIURI,
        nsIWebSocketChannel, nsIWebSocketProtocolHandler,
    },
};

#[xpcom(implement(nsICtapCableWebSocket), atomic)]
pub struct WebSocket {}

impl WebSocket {
    pub fn new() -> Result<RefPtr<WebSocket>> {
        let ws: RefPtr<WebSocket> = WebSocket::allocate(InitWebSocket {});

        Ok(ws)
    }

    xpcom_method!(connect_to_authenticator => ConnectToAuthenticator(
        aHandshake: *const nsICtapCableInitiatorHandshake,
        aWebSocketUri: *const nsACString,
        aCallback: *const nsICtapCableWebSocketCallback
    ));
    fn connect_to_authenticator(
        &self,
        handshake: &nsICtapCableInitiatorHandshake,
        web_socket_uri: &nsACString,
        callback: &nsICtapCableWebSocketCallback,
    ) -> Result {
        let script_security_manager = ScriptSecurityManager::service::<nsIScriptSecurityManager>()?;
        let system_principal: RefPtr<nsIPrincipal> =
            getter_addrefs(|p| unsafe { script_security_manager.GetSystemPrincipal(p) })?;

        let io = IO::service::<nsIIOService>()?;
        let uri: RefPtr<nsIURI> =
            getter_addrefs(|p| unsafe { io.NewURI(web_socket_uri, ptr::null(), ptr::null(), p) })?;

        let mut scheme = nsCString::new();
        unsafe { uri.GetScheme(&mut *scheme) }.to_result()?;
        let is_wss = scheme == "wss";
        if scheme != "ws" && !is_wss {
            error!("WebSocket URI scheme must be 'ws' or 'wss', got {scheme}");
            return Err(NS_ERROR_INVALID_ARG);
        }

        let mut offline = false;
        unsafe { io.GetOffline(&mut offline) }.to_result()?;
        if offline {
            warn!("ConnectToAuthenticator: network is offline");
            return Err(NS_ERROR_FAILURE);
        }

        let handler = xpcom::create_instance::<nsIWebSocketProtocolHandler>(if is_wss {
            c"@mozilla.org/network/protocol;1?name=wss"
        } else {
            c"@mozilla.org/network/protocol;1?name=ws"
        })
        .ok_or(NS_ERROR_FAILURE)?;

        let socket: RefPtr<nsIWebSocketChannel> =
            getter_addrefs(|p| unsafe { handler.NewWebSocketChannel(p) })?;

        unsafe {
            socket.InitLoadInfo(
                ptr::null(),
                &*system_principal,
                ptr::null(),
                nsILoadInfo::SEC_ALLOW_CROSS_ORIGIN_SEC_CONTEXT_IS_NULL,
                nsIContentPolicy::TYPE_WEBSOCKET,
            )
        }
        .to_result()?;

        let protocol = nsCString::from("fido.cable");
        unsafe { socket.SetProtocol(&*protocol) }.to_result()?;
        unsafe {
            callback.StatusUpdate(nsICtapCableWebSocketCallback::STATUS_CONNECTING_TO_TUNNEL_SERVER)
        }
        .to_result()?;

        // FIXME: Rust XPCOM bindings don't support `jsval` parameter used by `nsIWebSocketChannel::AsyncOpen`

        warn!("connect_to_authenticator not implemented");
        Ok(())
    }

    xpcom_method!(cancel => Cancel());
    fn cancel(&self) -> Result {
        error!("cancel not implemented");
        Err(NS_ERROR_NOT_IMPLEMENTED)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ctap_websocket_constructor(
    iid: *const xpcom::nsIID,
    result: *mut *mut xpcom::reexports::libc::c_void,
) -> nserror::nsresult {
    let ws = match WebSocket::new() {
        Ok(ws) => ws,
        Err(e) => return e,
    };
    unsafe { ws.QueryInterface(iid, result) }
}
