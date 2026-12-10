/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

use super::client_data::ClientDataHash;
use super::commands::get_assertion::{GetAssertion, GetAssertionExtensions, GetAssertionOptions};
use super::commands::{CtapResponse, PinUvAuthCommand, RequestCtap1, Retryable};
use crate::consts::{PARAMETER_SIZE, U2F_AUTHENTICATE, U2F_CHECK_IS_REGISTERED};
use crate::crypto::PinUvAuthToken;
use crate::ctap2::server::{PublicKeyCredentialDescriptor, RelyingParty};
use crate::errors::AuthenticatorError;
use crate::transport::errors::{ApduErrorStatus, HIDError};
use crate::transport::{FidoDevice, FidoProtocol, VirtualFidoDevice};
use crate::u2ftypes::CTAP1RequestAPDU;
use crate::StatusUpdate;
use sha2::{Digest, Sha256};
use std::sync::mpsc::Sender;

/// This command is used to check which key_handle is valid for this
/// token. This is sent before a GetAssertion command, to determine which
/// is valid for a specific token and which key_handle GetAssertion
/// should send to the token. Or before a MakeCredential command, to determine
/// if this token is already registered or not.
#[derive(Debug)]
pub struct CheckKeyHandle<'assertion> {
    pub key_handle: &'assertion [u8],
    pub client_data_hash: &'assertion [u8],
    pub rp: &'assertion RelyingParty,
}

type EmptyResponse = ();
impl CtapResponse for EmptyResponse {}

impl<'assertion> RequestCtap1 for CheckKeyHandle<'assertion> {
    type Output = EmptyResponse;
    type AdditionalInfo = ();

    fn ctap1_format(&self) -> Result<(Vec<u8>, Self::AdditionalInfo), HIDError> {
        // In theory, we only need to do this for up=true, for up=false, we could
        // use U2F_DONT_ENFORCE_USER_PRESENCE_AND_SIGN instead and use the answer directly.
        // But that would involve another major refactoring to implement, and so we accept
        // that we will send the final request twice to the authenticator. Once with
        // U2F_CHECK_IS_REGISTERED followed by U2F_DONT_ENFORCE_USER_PRESENCE_AND_SIGN.
        let flags = U2F_CHECK_IS_REGISTERED;
        let mut auth_data = Vec::with_capacity(2 * PARAMETER_SIZE + 1 + self.key_handle.len());

        auth_data.extend_from_slice(self.client_data_hash);
        auth_data.extend_from_slice(self.rp.hash().as_ref());
        auth_data.extend_from_slice(&[self.key_handle.len() as u8]);
        auth_data.extend_from_slice(self.key_handle);
        let cmd = U2F_AUTHENTICATE;
        let apdu = CTAP1RequestAPDU::serialize(cmd, flags, &auth_data)?;
        Ok((apdu, ()))
    }

    fn handle_response_ctap1<Dev: FidoDevice>(
        &self,
        _dev: &mut Dev,
        status: Result<(), ApduErrorStatus>,
        _input: &[u8],
        _add_info: &Self::AdditionalInfo,
    ) -> Result<Self::Output, Retryable<HIDError>> {
        // From the U2F-spec: https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-raw-message-formats-v1.2-ps-20170411.html#registration-request-message---u2f_register
        // if the control byte is set to 0x07 by the FIDO Client, the U2F token is supposed to
        // simply check whether the provided key handle was originally created by this token,
        // and whether it was created for the provided application parameter. If so, the U2F
        // token MUST respond with an authentication response
        // message:error:test-of-user-presence-required (note that despite the name this
        // signals a success condition). If the key handle was not created by this U2F
        // token, or if it was created for a different application parameter, the token MUST
        // respond with an authentication response message:error:bad-key-handle.
        match status {
            Ok(_) | Err(ApduErrorStatus::ConditionsNotSatisfied) => Ok(()),
            Err(e) => Err(Retryable::Error(HIDError::ApduStatus(e))),
        }
    }

    fn send_to_virtual_device<Dev: VirtualFidoDevice>(
        &self,
        dev: &mut Dev,
    ) -> Result<Self::Output, HIDError> {
        dev.check_key_handle(self)
    }
}

/// "pre-flight": In order to determine whether authenticatorMakeCredential's excludeList or
/// authenticatorGetAssertion's allowList contain credential IDs that are already
/// present on an authenticator, a platform typically invokes authenticatorGetAssertion
/// with the "up" option key set to false and optionally pinUvAuthParam one or more times.
/// For CTAP1, the resulting list will always be of length 1.
pub(crate) fn do_credential_list_filtering_ctap1<Dev: FidoDevice>(
    dev: &mut Dev,
    cred_list: &[PublicKeyCredentialDescriptor],
    rp: &RelyingParty,
    client_data_hash: &ClientDataHash,
    status: &Sender<StatusUpdate>,
) -> Option<PublicKeyCredentialDescriptor> {
    let key_handle = cred_list
        .iter()
        // key-handles in CTAP1 are limited to 255 bytes, but are not limited in CTAP2.
        // Filter out key-handles that are too long (can happen if this is a CTAP2-request,
        // but the token only speaks CTAP1).
        .filter(|key_handle| key_handle.id.len() < 256)
        .find_map(|key_handle| {
            let check_command = CheckKeyHandle {
                key_handle: key_handle.id.as_ref(),
                client_data_hash: client_data_hash.as_ref(),
                rp,
            };
            let res = dev.send_ctap1(&check_command, Some(status));
            match res {
                Ok(_) => Some(key_handle.clone()),
                _ => None,
            }
        });
    key_handle
}

/// "pre-flight": In order to determine whether authenticatorMakeCredential's excludeList or
/// authenticatorGetAssertion's allowList contain credential IDs that are already
/// present on an authenticator, a platform typically invokes authenticatorGetAssertion
/// with the "up" option key set to false and optionally pinUvAuthParam one or more times.
pub(crate) fn do_credential_list_filtering_ctap2<Dev: FidoDevice>(
    dev: &mut Dev,
    cred_list: &[PublicKeyCredentialDescriptor],
    rp: &RelyingParty,
    pin_uv_auth_token: Option<PinUvAuthToken>,
    status: &Sender<StatusUpdate>,
) -> Result<Vec<PublicKeyCredentialDescriptor>, AuthenticatorError> {
    let info = dev
        .get_authenticator_info()
        .ok_or(HIDError::DeviceNotInitialized)?;
    let mut cred_list = cred_list.to_vec();
    // Step 1.0: Find out how long the exclude_list/allow_list is allowed to be
    //           If the token doesn't tell us, we assume a length of 1
    let mut chunk_size = match info.max_credential_count_in_list {
        // Length 0 is not allowed by the spec, so we assume the device can't be trusted, which means
        // falling back to a chunk size of 1 as the bare minimum.
        None | Some(0) => 1,
        Some(x) => x,
    };

    // Step 1.1: The device only supports keys up to a certain length.
    //           Filter out all keys that are longer, because they can't be
    //           from this device anyways.
    match info.max_credential_id_length {
        None => { /* no-op */ }
        // Length 0 is not allowed by the spec, so we assume the device can't be trusted, which means
        // falling back to a chunk size of 1 as the bare minimum.
        Some(0) => {
            chunk_size = 1;
        }
        Some(max_key_length) => {
            cred_list.retain(|k| k.id.len() <= max_key_length);
        }
    }

    let chunked_list = cred_list.chunks(chunk_size);

    // Step 2: If we have more than one chunk: Loop over all, doing GetAssertion
    //         and if one of them comes back with a success, use only that chunk.
    let mut final_list = Vec::new();
    for chunk in chunked_list {
        let mut silent_assert = GetAssertion::new(
            ClientDataHash(Sha256::digest("").into()),
            rp.clone(),
            chunk.to_vec(),
            GetAssertionOptions {
                user_verification: None, // defaults to Some(false) if puap is absent
                user_presence: Some(false),
            },
            GetAssertionExtensions::default(),
        );
        silent_assert.set_pin_uv_auth_param(pin_uv_auth_token.clone())?;
        match dev.send_msg(&silent_assert, Some(status)) {
            Ok(mut response) => {
                // This chunk contains a key_handle that is already known to the device.
                // Filter out all credentials the device returned. Those are valid.
                let credential_ids = response
                    .iter_mut()
                    .filter_map(|result| {
                        // CTAP 2.0 devices can omit the credentials in their response,
                        // if the given allowList was only 1 entry long. If so, we have
                        // to fill it in ourselfs.
                        if chunk.len() == 1 && result.assertion.credentials.is_none() {
                            Some(chunk[0].clone())
                        } else {
                            result.assertion.credentials.take()
                        }
                    })
                    .collect();
                // Replace credential_id_list with the valid credentials
                final_list = credential_ids;
                break;
            }
            Err(_) => {
                // No-op: Go to next chunk.
                // NOTE: while we expect a StatusCode::NoCredentials error here, some tokens return
                // other values.
                continue;
            }
        }
    }

    // Step 3: Now ExcludeList/AllowList is either empty or has one batch with a 'known' credential.
    //         Send it as a normal Request and expect a "CredentialExcluded"-error in case of
    //         MakeCredential or a Success in case of GetAssertion
    Ok(final_list)
}

pub(crate) fn silently_discover_credentials<Dev: FidoDevice>(
    dev: &mut Dev,
    cred_list: &[PublicKeyCredentialDescriptor],
    rp: &RelyingParty,
    client_data_hash: &ClientDataHash,
    status: &Sender<StatusUpdate>,
) -> Vec<PublicKeyCredentialDescriptor> {
    if dev.get_protocol() == FidoProtocol::CTAP2 {
        if let Ok(cred_list) = do_credential_list_filtering_ctap2(dev, cred_list, rp, None, status)
        {
            return cred_list;
        }
    } else if let Some(key_handle) =
        do_credential_list_filtering_ctap1(dev, cred_list, rp, client_data_hash, status)
    {
        return vec![key_handle];
    }
    vec![]
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::{
        authenticatorservice::{RegisterArgs, SignArgs},
        crypto::{COSEAlgorithm, COSEEC2Key, COSEKey, COSEKeyType, Curve},
        ctap2::{
            attestation::{
                AAGuid, AttestationStatement, AttestedCredentialData, AuthenticatorData,
                AuthenticatorDataFlags, Extension,
            },
            commands::{
                make_credentials::{
                    dummy_make_credentials_cmd, MakeCredentials, MakeCredentialsExtensions,
                    MakeCredentialsOptions,
                },
                CommandError, StatusCode,
            },
            register,
            server::{
                AuthenticationExtensionsClientInputs, AuthenticationExtensionsClientOutputs,
                AuthenticatorAttachment, PublicKeyCredentialParameters,
                PublicKeyCredentialUserEntity, ResidentKeyRequirement, RpIdHash, Transport,
                UserVerificationRequirement,
            },
            sign,
        },
        statecallback::StateCallback,
        transport::{
            device_selector::tests::{
                make_device_simple_u2f, make_device_with_built_in_uv, make_device_with_pin,
            },
            hid::HIDDevice,
            platform::device::Device,
        },
        Assertion, GetAssertionResult, MakeCredentialsResult,
    };
    use std::{assert_matches, sync::mpsc::channel};

    fn new_relying_party(name: &str) -> RelyingParty {
        RelyingParty {
            id: String::from(name),
            name: Some(String::from(name)),
        }
    }

    fn new_silent_assert(
        rp: &RelyingParty,
        allow_list: &[PublicKeyCredentialDescriptor],
    ) -> GetAssertion {
        GetAssertion::new(
            ClientDataHash(Sha256::digest("").into()),
            rp.clone(),
            allow_list.to_vec(),
            GetAssertionOptions {
                user_verification: None, // defaults to Some(false) if puap is absent
                user_presence: Some(false),
            },
            GetAssertionExtensions::default(),
        )
    }

    fn new_credential(fill: u8, repeat: usize) -> PublicKeyCredentialDescriptor {
        PublicKeyCredentialDescriptor {
            id: vec![fill; repeat],
            transports: vec![Transport::USB],
        }
    }

    fn new_assertion_response(
        rp: &RelyingParty,
        cred: Option<&PublicKeyCredentialDescriptor>,
    ) -> GetAssertionResult {
        let credential_data = cred.map(|cred| AttestedCredentialData {
            aaguid: AAGuid::default(),
            credential_id: cred.id.clone(),
            credential_public_key: COSEKey {
                alg: COSEAlgorithm::RS256,
                key: COSEKeyType::EC2(COSEEC2Key {
                    curve: Curve::SECP256R1,
                    x: vec![],
                    y: vec![],
                }),
            },
        });
        GetAssertionResult {
            assertion: Assertion {
                credentials: cred.cloned(),
                auth_data: AuthenticatorData {
                    rp_id_hash: rp.hash(),
                    flags: AuthenticatorDataFlags::empty(),
                    counter: 0,
                    credential_data,
                    extensions: Extension::default(),
                },
                signature: vec![],
                user: None,
            },
            attachment: AuthenticatorAttachment::Platform,
            extensions: AuthenticationExtensionsClientOutputs::default(),
            user_selected: None,
            large_blob_key: None,
            large_blob_array: None,
        }
    }

    fn new_check_key_handle<'a>(
        rp: &'a RelyingParty,
        client_data_hash: &'a ClientDataHash,
        cred: &'a PublicKeyCredentialDescriptor,
    ) -> CheckKeyHandle<'a> {
        CheckKeyHandle {
            key_handle: cred.id.as_ref(),
            client_data_hash: client_data_hash.as_ref(),
            rp,
        }
    }

    #[test]
    fn test_preflight_ctap1_empty() {
        let mut dev = Device::new("preflight").unwrap();
        make_device_simple_u2f(&mut dev);
        let client_data_hash = ClientDataHash(Sha256::digest("").into());
        let rp = new_relying_party("preflight test");
        let (tx, _rx) = channel();
        let res = silently_discover_credentials(&mut dev, &[], &rp, &client_data_hash, &tx);
        assert!(res.is_empty());
    }

    #[test]
    fn test_preflight_ctap1_multiple_replies() {
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_simple_u2f(&mut dev);
        let rp = new_relying_party("preflight test");
        let cdh = ClientDataHash(Sha256::digest("").into());
        let allow_list = vec![
            new_credential(4, 4),
            new_credential(3, 4),
            new_credential(2, 4),
            new_credential(1, 4),
        ];
        dev.add_upcoming_ctap1_request(&new_check_key_handle(&rp, &cdh, &allow_list[0]));
        dev.add_upcoming_ctap_error(HIDError::ApduStatus(
            ApduErrorStatus::WrongData, // Not a registered cred
        ));
        dev.add_upcoming_ctap1_request(&new_check_key_handle(&rp, &cdh, &allow_list[1]));
        dev.add_upcoming_ctap_error(HIDError::ApduStatus(
            ApduErrorStatus::WrongData, // Not a registered cred
        ));
        dev.add_upcoming_ctap1_request(&new_check_key_handle(&rp, &cdh, &allow_list[2]));
        dev.add_upcoming_ctap_response(()); // Valid credential - the code exits here now and doesn't even look at the last one

        let (tx, _rx) = channel();
        let res = silently_discover_credentials(&mut dev, &allow_list, &rp, &cdh, &tx);
        assert_eq!(res, vec![allow_list[2].clone()]);
    }

    #[test]
    fn test_preflight_ctap1_too_long_entries() {
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_simple_u2f(&mut dev);
        let rp = new_relying_party("preflight test");
        let cdh = ClientDataHash(Sha256::digest("").into());
        let allow_list = vec![
            new_credential(4, 300), // ctap1 limit is 256
            new_credential(3, 4),
            new_credential(2, 4),
            new_credential(1, 4),
        ];
        // allow_list[0] is filtered out due to its size
        dev.add_upcoming_ctap1_request(&new_check_key_handle(&rp, &cdh, &allow_list[1]));
        dev.add_upcoming_ctap_error(HIDError::ApduStatus(
            ApduErrorStatus::WrongData, // Not a registered cred
        ));
        dev.add_upcoming_ctap1_request(&new_check_key_handle(&rp, &cdh, &allow_list[2]));
        dev.add_upcoming_ctap_response(()); // Valid credential - the code exits here now and doesn't even look at the last one

        let (tx, _rx) = channel();
        let res = silently_discover_credentials(&mut dev, &allow_list, &rp, &cdh, &tx);
        assert_eq!(res, vec![allow_list[2].clone()]);
    }

    #[test]
    fn test_preflight_ctap2_empty() {
        let mut dev = Device::new("preflight").unwrap();
        make_device_with_pin(&mut dev);
        let rp = new_relying_party("preflight test");
        let client_data_hash = ClientDataHash(Sha256::digest("").into());
        let (tx, _rx) = channel();
        let res = silently_discover_credentials(&mut dev, &[], &rp, &client_data_hash, &tx);
        assert!(res.is_empty());
    }

    #[test]
    fn test_preflight_ctap20_no_cred_data() {
        // CTAP2.0 tokens are allowed to not send any credential-data in their
        // response, if the allow-list is of length one. See https://github.com/mozilla/authenticator-rs/issues/319
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_with_pin(&mut dev);
        let rp = new_relying_party("preflight test");
        let client_data_hash = ClientDataHash(Sha256::digest("").into());
        let allow_list = vec![new_credential(1, 4)];
        dev.add_upcoming_ctap2_request(&new_silent_assert(&rp, &allow_list));
        dev.add_upcoming_ctap_response(vec![new_assertion_response(&rp, None)]);
        let (tx, _rx) = channel();
        let res = silently_discover_credentials(&mut dev, &allow_list, &rp, &client_data_hash, &tx);
        assert_eq!(res, allow_list);
    }

    #[test]
    fn test_preflight_ctap2_one_valid_entry() {
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_with_pin(&mut dev);
        let rp = new_relying_party("preflight test");
        let client_data_hash = ClientDataHash(Sha256::digest("").into());
        let allow_list = vec![new_credential(1, 4)];
        dev.add_upcoming_ctap2_request(&new_silent_assert(&rp, &allow_list));
        dev.add_upcoming_ctap_response(vec![new_assertion_response(&rp, Some(&allow_list[0]))]);
        let (tx, _rx) = channel();
        let res = silently_discover_credentials(&mut dev, &allow_list, &rp, &client_data_hash, &tx);
        assert_eq!(res, allow_list);
    }

    #[test]
    fn test_preflight_ctap2_multiple_entries() {
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_with_pin(&mut dev);
        let rp = new_relying_party("preflight test");
        let client_data_hash = ClientDataHash(Sha256::digest("").into());
        let allow_list = vec![
            new_credential(3, 4),
            new_credential(2, 4),
            new_credential(1, 4),
            new_credential(0, 4),
        ];
        // Our test device doesn't say how many allow_list-entries it supports, so our code
        // defaults to one. Thus three requests, with three answers. Only one of them
        // valid.
        dev.add_upcoming_ctap2_request(&new_silent_assert(&rp, &[allow_list[0].clone()]));
        dev.add_upcoming_ctap2_request(&new_silent_assert(&rp, &[allow_list[1].clone()]));
        dev.add_upcoming_ctap2_request(&new_silent_assert(&rp, &[allow_list[2].clone()]));
        dev.add_upcoming_ctap_error(HIDError::Command(CommandError::StatusCode(
            StatusCode::NoCredentials,
            None,
        )));
        dev.add_upcoming_ctap_error(HIDError::Command(CommandError::StatusCode(
            StatusCode::NoCredentials,
            None,
        )));
        dev.add_upcoming_ctap_response(vec![new_assertion_response(&rp, Some(&allow_list[2]))]);
        let (tx, _rx) = channel();
        let res = silently_discover_credentials(&mut dev, &allow_list, &rp, &client_data_hash, &tx);
        assert_eq!(res, vec![allow_list[2].clone()]);
    }

    #[test]
    fn test_preflight_ctap2_multiple_replies() {
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_with_pin(&mut dev);
        let rp = new_relying_party("preflight test");
        let client_data_hash = ClientDataHash(Sha256::digest("").into());
        let allow_list = vec![
            new_credential(4, 4),
            new_credential(3, 4),
            new_credential(2, 4),
            new_credential(1, 4),
        ];
        let mut info = dev.get_authenticator_info().unwrap().clone();
        info.max_credential_count_in_list = Some(5);
        dev.set_authenticator_info(info);
        // Our test device now says that it supports 5 allow_list-entries,
        // so we can send all of them in one request
        dev.add_upcoming_ctap2_request(&new_silent_assert(&rp, &allow_list));
        dev.add_upcoming_ctap_response(vec![
            new_assertion_response(&rp, Some(&allow_list[1])),
            new_assertion_response(&rp, Some(&allow_list[2])),
            new_assertion_response(&rp, Some(&allow_list[3])),
        ]);
        let (tx, _rx) = channel();
        let res = silently_discover_credentials(&mut dev, &allow_list, &rp, &client_data_hash, &tx);
        assert_eq!(res, allow_list[1..].to_vec());
    }

    #[test]
    fn test_preflight_ctap2_multiple_replies_some_invalid() {
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_with_pin(&mut dev);
        let rp = new_relying_party("preflight test");
        let client_data_hash = ClientDataHash(Sha256::digest("").into());
        let allow_list = vec![
            new_credential(4, 4),
            new_credential(3, 4),
            new_credential(2, 4),
            new_credential(1, 4),
        ];
        let mut info = dev.get_authenticator_info().unwrap().clone();
        info.max_credential_count_in_list = Some(5);
        dev.set_authenticator_info(info);
        // Our test device now says that it supports 5 allow_list-entries,
        // so we can send all of them in one request
        dev.add_upcoming_ctap2_request(&new_silent_assert(&rp, &allow_list));
        dev.add_upcoming_ctap_response(vec![
            new_assertion_response(&rp, Some(&allow_list[1])),
            new_assertion_response(&rp, None), // This will be ignored
            new_assertion_response(&rp, Some(&allow_list[2])),
            new_assertion_response(&rp, None), // This will be ignored
        ]);
        let (tx, _rx) = channel();
        let res = silently_discover_credentials(&mut dev, &allow_list, &rp, &client_data_hash, &tx);
        assert_eq!(res, allow_list[1..=2].to_vec());
    }

    #[test]
    fn test_preflight_ctap2_too_long_entries() {
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_with_pin(&mut dev);
        let rp = new_relying_party("preflight test");
        let client_data_hash = ClientDataHash(Sha256::digest("").into());
        let allow_list = vec![
            new_credential(4, 50), // too long
            new_credential(3, 4),
            new_credential(2, 50), // too long
            new_credential(1, 4),
        ];
        let mut info = dev.get_authenticator_info().unwrap().clone();
        info.max_credential_count_in_list = Some(5);
        info.max_credential_id_length = Some(20);
        dev.set_authenticator_info(info);
        // Our test device now says that it supports 5 allow_list-entries,
        // so we can send all of them in one request, except for those
        // that got pre-filtered, as they were too long.
        dev.add_upcoming_ctap2_request(&new_silent_assert(
            &rp,
            &[allow_list[1].clone(), allow_list[3].clone()],
        ));
        let (tx, _rx) = channel();
        dev.add_upcoming_ctap_response(vec![new_assertion_response(&rp, Some(&allow_list[1]))]);
        let res = silently_discover_credentials(&mut dev, &allow_list, &rp, &client_data_hash, &tx);
        assert_eq!(res, vec![allow_list[1].clone()]);
    }

    fn dummy_register_args() -> RegisterArgs {
        RegisterArgs {
            client_data_hash: [0x12; 32],
            relying_party: RelyingParty {
                id: "example.com".to_string(),
                name: Some("Example".to_string()),
            },
            origin: "example.com".to_string(),
            user: PublicKeyCredentialUserEntity {
                id: vec![0x42; 32],
                name: Some("firefox@example.com".to_string()),
                display_name: Some("Firefox".to_string()),
            },
            pub_cred_params: vec![PublicKeyCredentialParameters {
                alg: COSEAlgorithm::ES256,
            }],
            exclude_list: vec![PublicKeyCredentialDescriptor {
                id: vec![0x23; 10],
                transports: vec![],
            }],
            user_verification_req: UserVerificationRequirement::Required,
            resident_key_req: ResidentKeyRequirement::Discouraged,
            extensions: AuthenticationExtensionsClientInputs::default(),
            pin: None,
            use_ctap1_fallback: false,
            disable_preflight_filter_ctap2: false,
        }
    }

    fn dummy_register_result() -> MakeCredentialsResult {
        MakeCredentialsResult {
            att_obj: crate::AttestationObject {
                auth_data: AuthenticatorData {
                    rp_id_hash: RpIdHash(Sha256::digest("example.com").into()),
                    flags: AuthenticatorDataFlags::USER_PRESENT
                        | AuthenticatorDataFlags::USER_VERIFIED,
                    counter: 1,
                    credential_data: Some(AttestedCredentialData {
                        aaguid: AAGuid([0x44; 16]),
                        credential_id: vec![4; 16],
                        credential_public_key: COSEKey {
                            alg: COSEAlgorithm::ES256,
                            key: COSEKeyType::EC2(COSEEC2Key {
                                curve: Curve::SECP256R1,
                                x: vec![],
                                y: vec![],
                            }),
                        },
                    }),
                    extensions: Default::default(),
                },
                att_stmt: AttestationStatement::None,
            },
            attachment: AuthenticatorAttachment::CrossPlatform,
            extensions: Default::default(),
            ep_attestation: None,
            large_blob_key: None,
            unsigned_extension_outputs: None,
        }
    }

    /// CTAP1 registration request.
    ///
    /// We should do the same thing regardless of the pre-flighting flag, because CTAP1 requires
    /// pre-flighting.
    #[test]
    fn test_register_ctap1() {
        let mut args = dummy_register_args();
        args.user_verification_req = UserVerificationRequirement::Discouraged;

        for disable_preflight_filter_ctap2 in [true, false] {
            args.disable_preflight_filter_ctap2 = disable_preflight_filter_ctap2;

            let mut dev = Device::new_skipping_serialization("preflight").unwrap();
            make_device_simple_u2f(&mut dev);

            let (status_tx, status_rx) = channel();
            let (result_tx, result_rx) = channel();
            let callback = StateCallback::new(Box::new(move |result| {
                result_tx.send(result).expect("send result from callback");
            }));

            let client_data_hash = ClientDataHash(args.client_data_hash.clone());

            // Pre-flight request
            dev.add_upcoming_ctap1_request(&new_check_key_handle(
                &args.relying_party,
                &client_data_hash,
                &args.exclude_list[0],
            ));
            dev.add_upcoming_ctap_error(HIDError::ApduStatus(
                ApduErrorStatus::WrongData, // Not a registered cred
            ));

            dev.add_upcoming_ctap1_request(&MakeCredentials {
                client_data_hash,
                rp: RelyingParty {
                    id: "example.com".to_string(),
                    name: None,
                },
                user: None,
                pub_cred_params: vec![PublicKeyCredentialParameters {
                    alg: COSEAlgorithm::ES256,
                }],
                exclude_list: vec![],
                extensions: MakeCredentialsExtensions::default(),
                options: MakeCredentialsOptions::default(),
                pin_uv_auth_param: None,
                enterprise_attestation: None,
                attestation_formats_preference: None,
            });
            // This is a CTAP2 response, but for this test we only care about the selection logic.
            dev.add_upcoming_ctap_response(dummy_register_result());

            assert!(register(
                &mut dev,
                args.clone(),
                status_tx,
                callback,
                &|| true
            ));

            // We should have been prompted for presence
            assert_matches!(
                status_rx.recv().expect("status update"),
                StatusUpdate::PresenceRequired
            );

            let result = result_rx
                .recv()
                .expect("expected a result from callback")
                .expect("expected a successful result from callback");
            assert_eq!(dummy_register_result(), result);
        }
    }

    /// CTAP1 registration request when a credential already exists.
    ///
    /// We should do the same thing regardless of the pre-flighting flag, because CTAP1 requires
    /// pre-flighting.
    #[test]
    fn test_register_ctap1_already_exists() {
        let mut args = dummy_register_args();
        args.user_verification_req = UserVerificationRequirement::Discouraged;

        for disable_preflight_filter_ctap2 in [true, false] {
            args.disable_preflight_filter_ctap2 = disable_preflight_filter_ctap2;

            let mut dev = Device::new_skipping_serialization("preflight").unwrap();
            make_device_simple_u2f(&mut dev);

            let (status_tx, status_rx) = channel();
            let (result_tx, result_rx) = channel();
            let callback = StateCallback::new(Box::new(move |result| {
                result_tx.send(result).expect("send result from callback");
            }));

            let client_data_hash = ClientDataHash(args.client_data_hash.clone());

            // Pre-flight request
            dev.add_upcoming_ctap1_request(&new_check_key_handle(
                &args.relying_party,
                &client_data_hash,
                &args.exclude_list[0],
            ));
            dev.add_upcoming_ctap_response(());

            // We should now get a dummy MakeCredentials request to wait for user interaction.
            dev.add_upcoming_ctap1_request(&dummy_make_credentials_cmd());
            // The actual error shouldn't matter.
            dev.add_upcoming_ctap_error(HIDError::ApduStatus(
                ApduErrorStatus::ConditionsNotSatisfied,
            ));

            assert!(!register(
                &mut dev,
                args.clone(),
                status_tx,
                callback,
                &|| true
            ));

            // We should have been prompted for presence
            assert_matches!(
                status_rx.recv().expect("status update"),
                StatusUpdate::PresenceRequired
            );

            let result = result_rx
                .recv()
                .expect("expected a result from callback")
                .expect_err("expected a failure result from callback");
            assert_matches!(result, AuthenticatorError::CredentialExcluded);
        }
    }

    /// CTAP2 registration request, with pre-flighting.
    #[test]
    fn test_preflight_register_ctap2() {
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_with_built_in_uv(&mut dev);

        let (status_tx, status_rx) = channel();
        let (result_tx, result_rx) = channel();
        let callback = StateCallback::new(Box::new(move |result| {
            result_tx.send(result).expect("send result from callback");
        }));

        let args = dummy_register_args();

        // Pre-flight GetAssertion request
        dev.add_upcoming_ctap2_request(&new_silent_assert(&args.relying_party, &args.exclude_list));
        dev.add_upcoming_ctap_error(HIDError::Command(CommandError::StatusCode(
            StatusCode::NoCredentials,
            None,
        )));

        dev.add_upcoming_ctap2_request(&MakeCredentials {
            client_data_hash: ClientDataHash([0x12; 32]),
            rp: RelyingParty {
                id: "example.com".to_string(),
                name: Some("Example".to_string()),
            },
            user: Some(PublicKeyCredentialUserEntity {
                id: vec![0x42; 32],
                name: Some("firefox@example.com".to_string()),
                display_name: Some("Firefox".to_string()),
            }),
            pub_cred_params: vec![PublicKeyCredentialParameters {
                alg: COSEAlgorithm::ES256,
            }],
            exclude_list: vec![],
            extensions: MakeCredentialsExtensions::default(),
            options: MakeCredentialsOptions {
                resident_key: Some(false),
                user_verification: Some(true),
            },
            pin_uv_auth_param: None,
            enterprise_attestation: None,
            attestation_formats_preference: None,
        });
        dev.add_upcoming_ctap_response(dummy_register_result());

        assert!(register(&mut dev, args, status_tx, callback, &|| true));

        // We should have been prompted for presence
        assert_matches!(
            status_rx.recv().expect("status update"),
            StatusUpdate::PresenceRequired
        );

        let result = result_rx
            .recv()
            .expect("expected a result from callback")
            .expect("expected a successful result from callback");
        assert_eq!(dummy_register_result(), result);
    }

    /// CTAP2 registration request, with pre-flighting, when the credential already exists.
    #[test]
    fn test_preflight_register_ctap2_already_exists() {
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_with_built_in_uv(&mut dev);

        let (status_tx, status_rx) = channel();
        let (result_tx, result_rx) = channel();
        let callback = StateCallback::new(Box::new(move |result| {
            result_tx.send(result).expect("send result from callback");
        }));

        let args = dummy_register_args();

        // Pre-flight GetAssertion request which says the credential already
        // exists.
        dev.add_upcoming_ctap2_request(&new_silent_assert(&args.relying_party, &args.exclude_list));
        dev.add_upcoming_ctap_response(vec![new_assertion_response(
            &args.relying_party,
            Some(&args.exclude_list[0]),
        )]);

        // Actual MakeCredential request will be our exclude list, that we'll fail
        dev.add_upcoming_ctap2_request(&MakeCredentials {
            client_data_hash: ClientDataHash([0x12; 32]),
            rp: RelyingParty {
                id: "example.com".to_string(),
                name: Some("Example".to_string()),
            },
            user: Some(PublicKeyCredentialUserEntity {
                id: vec![0x42; 32],
                name: Some("firefox@example.com".to_string()),
                display_name: Some("Firefox".to_string()),
            }),
            pub_cred_params: vec![PublicKeyCredentialParameters {
                alg: COSEAlgorithm::ES256,
            }],
            exclude_list: args.exclude_list.clone(),
            extensions: MakeCredentialsExtensions::default(),
            options: MakeCredentialsOptions {
                resident_key: Some(false),
                user_verification: Some(true),
            },
            pin_uv_auth_param: None,
            enterprise_attestation: None,
            attestation_formats_preference: None,
        });
        dev.add_upcoming_ctap_error(HIDError::Command(CommandError::StatusCode(
            StatusCode::CredentialExcluded,
            None,
        )));

        assert!(!register(&mut dev, args, status_tx, callback, &|| true));

        // We should have been prompted for presence
        assert_matches!(
            status_rx.recv().expect("status update"),
            StatusUpdate::PresenceRequired
        );

        let result = result_rx
            .recv()
            .expect("expected a result from callback")
            .expect_err("expected a failure result from callback");
        assert_matches!(result, AuthenticatorError::CredentialExcluded);
    }

    /// CTAP2 registration request, without pre-flighting.
    #[test]
    fn test_no_preflight_register_ctap2() {
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_with_built_in_uv(&mut dev);

        let (status_tx, status_rx) = channel();
        let (result_tx, result_rx) = channel();
        let callback = StateCallback::new(Box::new(move |result| {
            result_tx.send(result).expect("send result from callback");
        }));

        let mut args = dummy_register_args();
        args.disable_preflight_filter_ctap2 = true;

        // We should do a MakeCredentials immediately when pre-flight is disabled.
        dev.add_upcoming_ctap2_request(&MakeCredentials {
            client_data_hash: ClientDataHash([0x12; 32]),
            rp: RelyingParty {
                id: "example.com".to_string(),
                name: Some("Example".to_string()),
            },
            user: Some(PublicKeyCredentialUserEntity {
                id: vec![0x42; 32],
                name: Some("firefox@example.com".to_string()),
                display_name: Some("Firefox".to_string()),
            }),
            pub_cred_params: vec![PublicKeyCredentialParameters {
                alg: COSEAlgorithm::ES256,
            }],
            exclude_list: vec![PublicKeyCredentialDescriptor {
                id: vec![0x23; 10],
                transports: vec![],
            }],
            extensions: MakeCredentialsExtensions::default(),
            options: MakeCredentialsOptions {
                resident_key: Some(false),
                user_verification: Some(true),
            },
            pin_uv_auth_param: None,
            enterprise_attestation: None,
            attestation_formats_preference: None,
        });
        dev.add_upcoming_ctap_response(dummy_register_result());

        assert!(register(&mut dev, args, status_tx, callback, &|| true));

        // We should have been prompted for presence
        assert_matches!(
            status_rx.recv().expect("status update"),
            StatusUpdate::PresenceRequired
        );

        let result = result_rx
            .recv()
            .expect("expected a result from callback")
            .expect("expected a successful result from callback");
        assert_eq!(dummy_register_result(), result);
    }

    /// CTAP2 registration request, without pre-flighting, when the credential already exists.
    #[test]
    fn test_no_preflight_register_ctap2_already_exists() {
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_with_built_in_uv(&mut dev);

        let (status_tx, status_rx) = channel();
        let (result_tx, result_rx) = channel();
        let callback = StateCallback::new(Box::new(move |result| {
            result_tx.send(result).expect("send result from callback");
        }));

        let mut args = dummy_register_args();
        args.disable_preflight_filter_ctap2 = true;

        // We should do a MakeCredentials immediately when pre-flight is disabled.
        // Actual MakeCredential request will be our exclude list, that we'll fail
        dev.add_upcoming_ctap2_request(&MakeCredentials {
            client_data_hash: ClientDataHash([0x12; 32]),
            rp: RelyingParty {
                id: "example.com".to_string(),
                name: Some("Example".to_string()),
            },
            user: Some(PublicKeyCredentialUserEntity {
                id: vec![0x42; 32],
                name: Some("firefox@example.com".to_string()),
                display_name: Some("Firefox".to_string()),
            }),
            pub_cred_params: vec![PublicKeyCredentialParameters {
                alg: COSEAlgorithm::ES256,
            }],
            exclude_list: args.exclude_list.clone(),
            extensions: MakeCredentialsExtensions::default(),
            options: MakeCredentialsOptions {
                resident_key: Some(false),
                user_verification: Some(true),
            },
            pin_uv_auth_param: None,
            enterprise_attestation: None,
            attestation_formats_preference: None,
        });
        dev.add_upcoming_ctap_error(HIDError::Command(CommandError::StatusCode(
            StatusCode::CredentialExcluded,
            None,
        )));

        assert!(!register(&mut dev, args, status_tx, callback, &|| true));

        // We should have been prompted for presence
        assert_matches!(
            status_rx.recv().expect("status update"),
            StatusUpdate::PresenceRequired
        );

        let result = result_rx
            .recv()
            .expect("expected a result from callback")
            .expect_err("expected a failure result from callback");
        assert_matches!(result, AuthenticatorError::CredentialExcluded);
    }

    fn dummy_sign_args() -> SignArgs {
        SignArgs {
            client_data_hash: [0x12; 32],
            origin: "example.com".to_string(),
            relying_party_id: "example.com".to_string(),
            allow_list: vec![
                PublicKeyCredentialDescriptor {
                    id: vec![0x23; 10],
                    transports: vec![],
                },
                PublicKeyCredentialDescriptor {
                    id: vec![4; 16],
                    transports: vec![],
                },
            ],
            user_verification_req: UserVerificationRequirement::Required,
            extensions: AuthenticationExtensionsClientInputs::default(),
            pin: None,
            use_ctap1_fallback: false,
            disable_preflight_filter_ctap2: false,
            user_presence_req: true,
        }
    }

    fn dummy_sign_result() -> GetAssertionResult {
        GetAssertionResult {
            assertion: Assertion {
                credentials: Some(PublicKeyCredentialDescriptor {
                    id: vec![4; 16],
                    transports: vec![],
                }),
                auth_data: AuthenticatorData {
                    rp_id_hash: RpIdHash(Sha256::digest("example.com").into()),
                    flags: AuthenticatorDataFlags::USER_PRESENT
                        | AuthenticatorDataFlags::USER_VERIFIED,
                    counter: 1,
                    credential_data: Some(AttestedCredentialData {
                        aaguid: AAGuid([0x44; 16]),
                        credential_id: vec![4; 16],
                        credential_public_key: COSEKey {
                            alg: COSEAlgorithm::ES256,
                            key: COSEKeyType::EC2(COSEEC2Key {
                                curve: Curve::SECP256R1,
                                x: vec![],
                                y: vec![],
                            }),
                        },
                    }),
                    extensions: Default::default(),
                },
                signature: vec![4; 4],
                user: Some(PublicKeyCredentialUserEntity {
                    id: vec![0x42; 32],
                    name: Some("firefox@example.com".to_string()),
                    display_name: Some("Firefox".to_string()),
                }),
            },
            attachment: AuthenticatorAttachment::CrossPlatform,
            extensions: Default::default(),
            user_selected: None,
            large_blob_key: None,
            large_blob_array: None,
        }
    }

    /// CTAP1 registration request.
    ///
    /// We should do the same thing regardless of the pre-flighting flag, because CTAP1 requires
    /// pre-flighting.
    #[test]
    fn test_sign_ctap1() {
        let mut args = dummy_sign_args();
        args.user_verification_req = UserVerificationRequirement::Discouraged;
        let rp = RelyingParty {
            id: "example.com".to_string(),
            name: None,
        };

        for disable_preflight_filter_ctap2 in [true, false] {
            args.disable_preflight_filter_ctap2 = disable_preflight_filter_ctap2;

            let mut dev = Device::new_skipping_serialization("preflight").unwrap();
            make_device_simple_u2f(&mut dev);

            let (status_tx, status_rx) = channel();
            let (result_tx, result_rx) = channel();
            let callback = StateCallback::new(Box::new(move |result| {
                result_tx.send(result).expect("send result from callback");
            }));

            let client_data_hash = ClientDataHash(args.client_data_hash.clone());

            // Pre-flight requests
            dev.add_upcoming_ctap1_request(&new_check_key_handle(
                &rp,
                &client_data_hash,
                &args.allow_list[0],
            ));
            dev.add_upcoming_ctap_error(HIDError::ApduStatus(
                ApduErrorStatus::WrongData, // Not a registered cred
            ));

            dev.add_upcoming_ctap1_request(&new_check_key_handle(
                &rp,
                &client_data_hash,
                &args.allow_list[1],
            ));
            dev.add_upcoming_ctap_response(());

            // Actual GetAssertion request
            dev.add_upcoming_ctap1_request(&GetAssertion {
                client_data_hash: ClientDataHash([0x12; 32]),
                rp: rp.clone(),
                allow_list: vec![args.allow_list[1].clone()],
                extensions: Default::default(),
                options: GetAssertionOptions {
                    user_presence: Some(true),
                    user_verification: Some(false),
                },
                pin_uv_auth_param: None,
                enterprise_attestation: None,
                attestation_formats_preference: None,
            });
            // This is a CTAP2 response, but for this test we only care about the selection logic.
            dev.add_upcoming_ctap_response(vec![dummy_sign_result()]);

            assert!(sign(&mut dev, args.clone(), status_tx, callback, &|| true));

            // We should have been prompted for presence
            assert_matches!(
                status_rx.recv().expect("status update"),
                StatusUpdate::PresenceRequired
            );

            let result = result_rx
                .recv()
                .expect("expected a result from callback")
                .expect("expected a successful result from callback");
            assert_eq!(dummy_sign_result(), result);
        }
    }

    /// CTAP1 registration request when there are no credentials.
    ///
    /// We should do the same thing regardless of the pre-flighting flag, because CTAP1 requires
    /// pre-flighting.
    #[test]
    fn test_sign_ctap1_no_credentials() {
        let mut args = dummy_sign_args();
        args.user_verification_req = UserVerificationRequirement::Discouraged;
        let rp = RelyingParty {
            id: "example.com".to_string(),
            name: None,
        };

        for disable_preflight_filter_ctap2 in [true, false] {
            args.disable_preflight_filter_ctap2 = disable_preflight_filter_ctap2;

            let mut dev = Device::new_skipping_serialization("preflight").unwrap();
            make_device_simple_u2f(&mut dev);

            let (status_tx, status_rx) = channel();
            let (result_tx, result_rx) = channel();
            let callback = StateCallback::new(Box::new(move |result| {
                result_tx.send(result).expect("send result from callback");
            }));

            let client_data_hash = ClientDataHash(args.client_data_hash.clone());

            // Pre-flight requests
            dev.add_upcoming_ctap1_request(&new_check_key_handle(
                &rp,
                &client_data_hash,
                &args.allow_list[0],
            ));
            dev.add_upcoming_ctap_error(HIDError::ApduStatus(
                ApduErrorStatus::WrongData, // Not a registered cred
            ));

            dev.add_upcoming_ctap1_request(&new_check_key_handle(
                &rp,
                &client_data_hash,
                &args.allow_list[1],
            ));
            dev.add_upcoming_ctap_error(HIDError::ApduStatus(
                ApduErrorStatus::WrongData, // Not a registered cred
            ));

            // We should now get a dummy MakeCredentials request to wait for user interaction.
            dev.add_upcoming_ctap1_request(&dummy_make_credentials_cmd());
            // The actual error shouldn't matter.
            dev.add_upcoming_ctap_error(HIDError::ApduStatus(
                ApduErrorStatus::ConditionsNotSatisfied,
            ));

            assert!(!sign(&mut dev, args.clone(), status_tx, callback, &|| true));

            // We should have been prompted for presence
            assert_matches!(
                status_rx.recv().expect("status update"),
                StatusUpdate::PresenceRequired
            );

            let result = result_rx
                .recv()
                .expect("expected a result from callback")
                .expect_err("expected a failure result from callback");
            assert_matches!(
                result,
                AuthenticatorError::HIDError(HIDError::Command(CommandError::StatusCode(
                    StatusCode::NoCredentials,
                    _,
                )))
            );
        }
    }

    /// CTAP2 sign request, with pre-flighting.
    #[test]
    fn test_preflight_sign_ctap2() {
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_with_built_in_uv(&mut dev);

        let (status_tx, status_rx) = channel();
        let (result_tx, result_rx) = channel();
        let callback = StateCallback::new(Box::new(move |result| {
            result_tx.send(result).expect("send result from callback");
        }));

        let args = dummy_sign_args();
        let rp = RelyingParty {
            id: "example.com".to_string(),
            name: Some("Example".to_string()),
        };

        // Pre-flight GetAssertion request
        dev.add_upcoming_ctap2_request(&new_silent_assert(&rp, &args.allow_list));
        dev.add_upcoming_ctap_response(vec![new_assertion_response(
            &rp,
            Some(&args.allow_list[1]),
        )]);

        // Actual GetAssertion request
        dev.add_upcoming_ctap2_request(&GetAssertion {
            client_data_hash: ClientDataHash([0x12; 32]),
            rp,
            allow_list: vec![args.allow_list[1].clone()],
            extensions: Default::default(),
            options: GetAssertionOptions {
                user_presence: Some(true),
                user_verification: Some(true),
            },
            pin_uv_auth_param: None,
            enterprise_attestation: None,
            attestation_formats_preference: None,
        });
        dev.add_upcoming_ctap_response(vec![dummy_sign_result()]);

        assert!(sign(&mut dev, args, status_tx, callback, &|| true));

        // We should have been prompted for presence
        assert_matches!(
            status_rx.recv().expect("status update"),
            StatusUpdate::PresenceRequired
        );

        let result = result_rx
            .recv()
            .expect("expected a result from callback")
            .expect("expected a successful result from callback");
        assert_eq!(dummy_sign_result(), result);
    }

    /// CTAP2 sign request, with pre-flighting, when there are no credentials.
    #[test]
    fn test_preflight_sign_ctap2_no_credentials() {
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_with_built_in_uv(&mut dev);

        let (status_tx, status_rx) = channel();
        let (result_tx, result_rx) = channel();
        let callback = StateCallback::new(Box::new(move |result| {
            result_tx.send(result).expect("send result from callback");
        }));

        let args = dummy_sign_args();
        let rp = RelyingParty {
            id: "example.com".to_string(),
            name: Some("Example".to_string()),
        };

        // Pre-flight GetAssertion request
        dev.add_upcoming_ctap2_request(&new_silent_assert(&rp, &args.allow_list));
        dev.add_upcoming_ctap_error(HIDError::Command(CommandError::StatusCode(
            StatusCode::NoCredentials,
            None,
        )));

        // We should now get a dummy MakeCredentials request to wait for user interaction.
        dev.add_upcoming_ctap2_request(&dummy_make_credentials_cmd());
        dev.add_upcoming_ctap_error(HIDError::Command(CommandError::StatusCode(
            StatusCode::PinNotSet,
            None,
        )));

        assert!(!sign(&mut dev, args, status_tx, callback, &|| true));

        // We should have been prompted for presence
        assert_matches!(
            status_rx.recv().expect("status update"),
            StatusUpdate::PresenceRequired
        );

        let result = result_rx
            .recv()
            .expect("expected a result from callback")
            .expect_err("expected a failure result from callback");
        assert_matches!(
            result,
            AuthenticatorError::HIDError(HIDError::Command(CommandError::StatusCode(
                StatusCode::NoCredentials,
                _,
            )))
        );
    }

    /// CTAP2 sign request, without pre-flighting.
    #[test]
    fn test_no_preflight_sign_ctap2() {
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_with_built_in_uv(&mut dev);

        let (status_tx, status_rx) = channel();
        let (result_tx, result_rx) = channel();
        let callback = StateCallback::new(Box::new(move |result| {
            result_tx.send(result).expect("send result from callback");
        }));

        let mut args = dummy_sign_args();
        args.disable_preflight_filter_ctap2 = true;
        let rp = RelyingParty {
            id: "example.com".to_string(),
            name: Some("Example".to_string()),
        };

        // Actual GetAssertion request
        dev.add_upcoming_ctap2_request(&GetAssertion {
            client_data_hash: ClientDataHash([0x12; 32]),
            rp,
            allow_list: args.allow_list.clone(),
            extensions: Default::default(),
            options: GetAssertionOptions {
                user_presence: Some(true),
                user_verification: Some(true),
            },
            pin_uv_auth_param: None,
            enterprise_attestation: None,
            attestation_formats_preference: None,
        });
        dev.add_upcoming_ctap_response(vec![dummy_sign_result()]);

        assert!(sign(&mut dev, args, status_tx, callback, &|| true));

        // We should have been prompted for presence
        assert_matches!(
            status_rx.recv().expect("status update"),
            StatusUpdate::PresenceRequired
        );

        let result = result_rx
            .recv()
            .expect("expected a result from callback")
            .expect("expected a successful result from callback");
        assert_eq!(dummy_sign_result(), result);
    }

    /// CTAP2 sign request, without pre-flighting, when there are no credentials.
    #[test]
    fn test_no_preflight_sign_ctap2_no_credentials() {
        let mut dev = Device::new_skipping_serialization("preflight").unwrap();
        make_device_with_built_in_uv(&mut dev);

        let (status_tx, status_rx) = channel();
        let (result_tx, result_rx) = channel();
        let callback = StateCallback::new(Box::new(move |result| {
            result_tx.send(result).expect("send result from callback");
        }));

        let mut args = dummy_sign_args();
        args.disable_preflight_filter_ctap2 = true;
        let rp = RelyingParty {
            id: "example.com".to_string(),
            name: Some("Example".to_string()),
        };

        // Actual GetAssertion request
        dev.add_upcoming_ctap2_request(&GetAssertion {
            client_data_hash: ClientDataHash([0x12; 32]),
            rp,
            allow_list: args.allow_list.clone(),
            extensions: Default::default(),
            options: GetAssertionOptions {
                user_presence: Some(true),
                user_verification: Some(true),
            },
            pin_uv_auth_param: None,
            enterprise_attestation: None,
            attestation_formats_preference: None,
        });
        dev.add_upcoming_ctap_error(HIDError::Command(CommandError::StatusCode(
            StatusCode::NoCredentials,
            None,
        )));

        assert!(!sign(&mut dev, args, status_tx, callback, &|| true));

        // We should have been prompted for presence
        assert_matches!(
            status_rx.recv().expect("status update"),
            StatusUpdate::PresenceRequired
        );

        let result = result_rx
            .recv()
            .expect("expected a result from callback")
            .expect_err("expected a failure result from callback");
        assert_matches!(
            result,
            AuthenticatorError::HIDError(HIDError::Command(CommandError::StatusCode(
                StatusCode::NoCredentials,
                _,
            )))
        );
    }
}
