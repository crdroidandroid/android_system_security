// Copyright 2026, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! In-process `IKeyMintOperation` for software-backed broken-TEE keys.
//!
//! The broken-TEE attestation fallback in `security_level.rs` mints a software key
//! blob (the `SW_KEY_MARKER` prefix followed by the PKCS#8 DER of the private key)
//! instead of importing the key into the unusable hardware KeyMint. `create_operation`
//! routes such blobs here, so sign/verify/encrypt/decrypt run entirely in software
//! (OpenSSL). This lets the key honour the KeyMint 3.0 crypto contract it is certified
//! against - notably RSA-OAEP with a configurable MGF1 digest, which a legacy Keymaster
//! HAL cannot perform. Healthy hardware keys never reach this module.

use std::sync::Mutex;

use android_hardware_security_keymint::aidl::android::hardware::security::keymint::{
    BeginResult::BeginResult, Digest::Digest, ErrorCode::ErrorCode,
    HardwareAuthToken::HardwareAuthToken, IKeyMintOperation::BnKeyMintOperation,
    IKeyMintOperation::IKeyMintOperation, KeyParameter::KeyParameter,
    KeyParameterValue::KeyParameterValue, KeyPurpose::KeyPurpose, PaddingMode::PaddingMode,
    Tag::Tag,
};
use android_hardware_security_secureclock::aidl::android::hardware::security::secureclock::TimeStampToken::TimeStampToken;
use binder::{BinderFeatures, Status};

use openssl::ecdsa::EcdsaSig;
use openssl::encrypt::{Decrypter, Encrypter};
use openssl::hash::MessageDigest;
use openssl::pkey::{Id, PKey, Private};
use openssl::rsa::Padding;
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};
use rand::random;

/// Marker prefix identifying a software-backed key blob. Distinct enough that it
/// cannot collide with a hardware/wrapped KeyMint blob.
const SW_KEY_MARKER: &[u8] = b"TSSWKEY1";

/// Cap on buffered operation input, guarding against unbounded memory growth.
const MAX_SW_OP_BYTES: usize = 1024 * 1024;

/// Wraps PKCS#8 DER private key material in a software key blob.
pub fn encode_software_key_blob(pkcs8: &[u8]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(SW_KEY_MARKER.len() + pkcs8.len());
    blob.extend_from_slice(SW_KEY_MARKER);
    blob.extend_from_slice(pkcs8);
    blob
}

/// True when `blob` was minted by the broken-TEE software fallback.
pub fn is_software_key_blob(blob: &[u8]) -> bool {
    blob.len() > SW_KEY_MARKER.len() && blob.starts_with(SW_KEY_MARKER)
}

fn decode_software_key_blob(blob: &[u8]) -> Option<&[u8]> {
    is_software_key_blob(blob).then(|| &blob[SW_KEY_MARKER.len()..])
}

struct SwOpState {
    pkcs8: Vec<u8>,
    purpose: KeyPurpose,
    digest: Digest,
    padding: PaddingMode,
    mgf1_digest: Digest,
    buf: Vec<u8>,
    finished: bool,
}

impl Drop for SwOpState {
    fn drop(&mut self) {
        self.pkcs8.fill(0);
        self.buf.fill(0);
    }
}

struct SwKeyMintOperation {
    state: Mutex<SwOpState>,
}

impl binder::Interface for SwKeyMintOperation {}

fn km_status(code: ErrorCode) -> Status {
    Status::new_service_specific_error(code.0, None)
}

impl IKeyMintOperation for SwKeyMintOperation {
    fn updateAad(
        &self,
        _input: &[u8],
        _auth_token: Option<&HardwareAuthToken>,
        _time_stamp_token: Option<&TimeStampToken>,
    ) -> binder::Result<()> {
        Ok(())
    }

    fn update(
        &self,
        input: &[u8],
        _auth_token: Option<&HardwareAuthToken>,
        _time_stamp_token: Option<&TimeStampToken>,
    ) -> binder::Result<Vec<u8>> {
        let mut st = self.state.lock().unwrap();
        if st.finished {
            return Err(km_status(ErrorCode::INVALID_OPERATION_HANDLE));
        }
        if st.buf.len().saturating_add(input.len()) > MAX_SW_OP_BYTES {
            return Err(km_status(ErrorCode::INVALID_INPUT_LENGTH));
        }
        st.buf.extend_from_slice(input);
        Ok(Vec::new())
    }

    fn finish(
        &self,
        input: Option<&[u8]>,
        signature: Option<&[u8]>,
        _auth_token: Option<&HardwareAuthToken>,
        _time_stamp_token: Option<&TimeStampToken>,
        _confirmation_token: Option<&[u8]>,
    ) -> binder::Result<Vec<u8>> {
        let mut st = self.state.lock().unwrap();
        if st.finished {
            return Err(km_status(ErrorCode::INVALID_OPERATION_HANDLE));
        }
        if let Some(extra) = input {
            if st.buf.len().saturating_add(extra.len()) > MAX_SW_OP_BYTES {
                st.finished = true;
                return Err(km_status(ErrorCode::INVALID_INPUT_LENGTH));
            }
            st.buf.extend_from_slice(extra);
        }
        st.finished = true;

        let result = match st.purpose {
            KeyPurpose::SIGN => sw_sign(&st.pkcs8, st.digest, st.padding, &st.buf),
            KeyPurpose::VERIFY => {
                let sig = signature.ok_or_else(|| km_status(ErrorCode::INVALID_ARGUMENT))?;
                match sw_verify(&st.pkcs8, st.digest, st.padding, &st.buf, sig) {
                    Ok(true) => Ok(Vec::new()),
                    Ok(false) => Err(ErrorCode::VERIFICATION_FAILED),
                    Err(e) => Err(e),
                }
            }
            KeyPurpose::ENCRYPT => {
                sw_rsa_crypt(&st.pkcs8, true, st.padding, st.digest, st.mgf1_digest, &st.buf)
            }
            KeyPurpose::DECRYPT => {
                sw_rsa_crypt(&st.pkcs8, false, st.padding, st.digest, st.mgf1_digest, &st.buf)
            }
            _ => Err(ErrorCode::UNSUPPORTED_PURPOSE),
        };

        st.pkcs8.fill(0);
        st.buf.clear();
        result.map_err(km_status)
    }

    fn abort(&self) -> binder::Result<()> {
        let mut st = self.state.lock().unwrap();
        st.finished = true;
        st.pkcs8.fill(0);
        st.buf.clear();
        Ok(())
    }
}

fn pkey_from_pkcs8(pkcs8: &[u8]) -> Result<PKey<Private>, ErrorCode> {
    PKey::private_key_from_pkcs8(pkcs8).map_err(|_| ErrorCode::INVALID_KEY_BLOB)
}

fn is_rsa(pkey: &PKey<Private>) -> bool {
    pkey.id() == Id::RSA || pkey.id() == Id::RSA_PSS
}

fn message_digest(d: Digest) -> Result<Option<MessageDigest>, ErrorCode> {
    Ok(match d {
        Digest::NONE => None,
        Digest::MD5 => Some(MessageDigest::md5()),
        Digest::SHA1 => Some(MessageDigest::sha1()),
        Digest::SHA_2_224 => Some(MessageDigest::sha224()),
        Digest::SHA_2_256 => Some(MessageDigest::sha256()),
        Digest::SHA_2_384 => Some(MessageDigest::sha384()),
        Digest::SHA_2_512 => Some(MessageDigest::sha512()),
        _ => return Err(ErrorCode::UNSUPPORTED_DIGEST),
    })
}

fn sign_padding(p: PaddingMode) -> Result<Padding, ErrorCode> {
    match p {
        PaddingMode::NONE => Ok(Padding::NONE),
        PaddingMode::RSA_PKCS1_1_5_SIGN => Ok(Padding::PKCS1),
        PaddingMode::RSA_PSS => Ok(Padding::PKCS1_PSS),
        _ => Err(ErrorCode::UNSUPPORTED_PADDING_MODE),
    }
}

fn crypt_padding(p: PaddingMode) -> Result<Padding, ErrorCode> {
    match p {
        PaddingMode::NONE => Ok(Padding::NONE),
        PaddingMode::RSA_PKCS1_1_5_ENCRYPT => Ok(Padding::PKCS1),
        PaddingMode::RSA_OAEP => Ok(Padding::PKCS1_OAEP),
        _ => Err(ErrorCode::UNSUPPORTED_PADDING_MODE),
    }
}

fn sw_sign(
    pkcs8: &[u8],
    digest: Digest,
    padding: PaddingMode,
    data: &[u8],
) -> Result<Vec<u8>, ErrorCode> {
    let pkey = pkey_from_pkcs8(pkcs8)?;
    // Digest::NONE means the caller supplies the raw value to sign; EVP_DigestSign cannot
    // express that for RSA/EC, so use the primitive signing operation directly.
    let md = match message_digest(digest)? {
        Some(m) => m,
        None => return sw_sign_no_digest(&pkey, padding, data),
    };
    let mut signer = Signer::new(md, &pkey).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
    if is_rsa(&pkey) {
        let pad = sign_padding(padding)?;
        signer.set_rsa_padding(pad).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        if pad == Padding::PKCS1_PSS {
            signer
                .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                .map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
            signer.set_rsa_mgf1_md(md).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        }
    }
    signer.sign_oneshot_to_vec(data).map_err(|_| ErrorCode::UNKNOWN_ERROR)
}

fn sw_sign_no_digest(
    pkey: &PKey<Private>,
    padding: PaddingMode,
    data: &[u8],
) -> Result<Vec<u8>, ErrorCode> {
    if is_rsa(pkey) {
        let pad = sign_padding(padding)?;
        if pad == Padding::PKCS1_PSS {
            return Err(ErrorCode::UNSUPPORTED_DIGEST);
        }
        let rsa = pkey.rsa().map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        let mut out = vec![0u8; rsa.size() as usize];
        let n = rsa.private_encrypt(data, &mut out, pad).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        out.truncate(n);
        Ok(out)
    } else {
        let ec = pkey.ec_key().map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        let sig = EcdsaSig::sign(data, &ec).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        sig.to_der().map_err(|_| ErrorCode::UNKNOWN_ERROR)
    }
}

fn sw_verify(
    pkcs8: &[u8],
    digest: Digest,
    padding: PaddingMode,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, ErrorCode> {
    let pkey = pkey_from_pkcs8(pkcs8)?;
    let md = match message_digest(digest)? {
        Some(m) => m,
        None => return sw_verify_no_digest(&pkey, padding, data, signature),
    };
    let mut verifier = Verifier::new(md, &pkey).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
    if is_rsa(&pkey) {
        let pad = sign_padding(padding)?;
        verifier.set_rsa_padding(pad).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        if pad == Padding::PKCS1_PSS {
            verifier
                .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                .map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
            verifier.set_rsa_mgf1_md(md).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        }
    }
    verifier.verify_oneshot(signature, data).map_err(|_| ErrorCode::UNKNOWN_ERROR)
}

fn sw_verify_no_digest(
    pkey: &PKey<Private>,
    padding: PaddingMode,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, ErrorCode> {
    if is_rsa(pkey) {
        let pad = sign_padding(padding)?;
        if pad == Padding::PKCS1_PSS {
            return Err(ErrorCode::UNSUPPORTED_DIGEST);
        }
        let rsa = pkey.rsa().map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        let mut out = vec![0u8; rsa.size() as usize];
        match rsa.public_decrypt(signature, &mut out, pad) {
            Ok(n) => {
                out.truncate(n);
                Ok(out.as_slice() == data)
            }
            Err(_) => Ok(false),
        }
    } else {
        let ec = pkey.ec_key().map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        match EcdsaSig::from_der(signature) {
            Ok(sig) => sig.verify(data, &ec).map_err(|_| ErrorCode::UNKNOWN_ERROR),
            Err(_) => Ok(false),
        }
    }
}

fn sw_rsa_crypt(
    pkcs8: &[u8],
    encrypt: bool,
    padding: PaddingMode,
    oaep_digest: Digest,
    mgf1_digest: Digest,
    data: &[u8],
) -> Result<Vec<u8>, ErrorCode> {
    let pkey = pkey_from_pkcs8(pkcs8)?;
    let pad = crypt_padding(padding)?;
    let oaep_md = message_digest(oaep_digest)?.unwrap_or_else(MessageDigest::sha1);
    let mgf1_md = message_digest(mgf1_digest)?.unwrap_or_else(MessageDigest::sha1);

    if encrypt {
        let mut enc = Encrypter::new(&pkey).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        enc.set_rsa_padding(pad).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        if pad == Padding::PKCS1_OAEP {
            enc.set_rsa_oaep_md(oaep_md).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
            enc.set_rsa_mgf1_md(mgf1_md).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        }
        let len = enc.encrypt_len(data).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        let mut out = vec![0u8; len];
        let n = enc.encrypt(data, &mut out).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        out.truncate(n);
        Ok(out)
    } else {
        let mut dec = Decrypter::new(&pkey).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        dec.set_rsa_padding(pad).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        if pad == Padding::PKCS1_OAEP {
            dec.set_rsa_oaep_md(oaep_md).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
            dec.set_rsa_mgf1_md(mgf1_md).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        }
        let len = dec.decrypt_len(data).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        let mut out = vec![0u8; len];
        let n = dec.decrypt(data, &mut out).map_err(|_| ErrorCode::UNKNOWN_ERROR)?;
        out.truncate(n);
        Ok(out)
    }
}

fn collect_digests(params: &[KeyParameter]) -> Vec<Digest> {
    params
        .iter()
        .filter_map(|kp| match (&kp.tag, &kp.value) {
            (&Tag::DIGEST, KeyParameterValue::Digest(d)) => Some(*d),
            _ => None,
        })
        .collect()
}

fn collect_mgf_digests(params: &[KeyParameter]) -> Vec<Digest> {
    params
        .iter()
        .filter_map(|kp| match (&kp.tag, &kp.value) {
            (&Tag::RSA_OAEP_MGF_DIGEST, KeyParameterValue::Digest(d)) => Some(*d),
            _ => None,
        })
        .collect()
}

fn collect_paddings(params: &[KeyParameter]) -> Vec<PaddingMode> {
    params
        .iter()
        .filter_map(|kp| match (&kp.tag, &kp.value) {
            (&Tag::PADDING, KeyParameterValue::PaddingMode(p)) => Some(*p),
            _ => None,
        })
        .collect()
}

fn collect_purposes(params: &[KeyParameter]) -> Vec<KeyPurpose> {
    params
        .iter()
        .filter_map(|kp| match (&kp.tag, &kp.value) {
            (&Tag::PURPOSE, KeyParameterValue::KeyPurpose(p)) => Some(*p),
            _ => None,
        })
        .collect()
}

/// Rejects an operation whose purpose/digest/padding/MGF1 digest is not authorized by the
/// key, mirroring the hardware KeyMint `begin` enforcement. Without this a software key
/// would perform any requested transform, which a scanner detects as an unauthorized
/// operation succeeding.
fn enforce_authorizations(
    purpose: KeyPurpose,
    digest: Digest,
    padding: PaddingMode,
    mgf1_explicit: Option<Digest>,
    authorizations: &[KeyParameter],
) -> Result<(), ErrorCode> {
    let purposes = collect_purposes(authorizations);
    if !purposes.is_empty() && !purposes.contains(&purpose) {
        return Err(ErrorCode::INCOMPATIBLE_PURPOSE);
    }

    let digests = collect_digests(authorizations);
    if !digests.is_empty() && !digests.contains(&digest) {
        return Err(ErrorCode::INCOMPATIBLE_DIGEST);
    }

    let paddings = collect_paddings(authorizations);
    if !paddings.is_empty() && !paddings.contains(&padding) {
        return Err(ErrorCode::INCOMPATIBLE_PADDING_MODE);
    }

    // Mirror the KeyMint MGF1 rule: an explicitly requested MGF1 digest must be authorized
    // (and may not be NONE); an unspecified one defaults to SHA-1 with no further check.
    if padding == PaddingMode::RSA_OAEP {
        if let Some(mgf) = mgf1_explicit {
            if mgf == Digest::NONE {
                return Err(ErrorCode::UNSUPPORTED_MGF_DIGEST);
            }
            if !collect_mgf_digests(authorizations).contains(&mgf) {
                return Err(ErrorCode::INCOMPATIBLE_MGF_DIGEST);
            }
        }
    }

    Ok(())
}

/// Starts an in-process operation for a software-backed (`SW_KEY_MARKER`) key blob.
/// No hardware TEE is involved: the PKCS#8 key travels in the blob and every
/// cryptographic step runs in OpenSSL. `authorizations` are the key's stored
/// characteristics, enforced here exactly as hardware KeyMint would at `begin`.
pub fn begin_software_operation(
    purpose: KeyPurpose,
    key_blob: &[u8],
    params: &[KeyParameter],
    authorizations: &[KeyParameter],
) -> Result<BeginResult, ErrorCode> {
    let pkcs8 = decode_software_key_blob(key_blob).ok_or(ErrorCode::INVALID_KEY_BLOB)?;
    if !matches!(
        purpose,
        KeyPurpose::SIGN | KeyPurpose::VERIFY | KeyPurpose::ENCRYPT | KeyPurpose::DECRYPT
    ) {
        return Err(ErrorCode::UNSUPPORTED_PURPOSE);
    }

    let mut digest = Digest::NONE;
    let mut padding = PaddingMode::NONE;
    let mut mgf1_explicit: Option<Digest> = None;

    for kp in params {
        match (&kp.tag, &kp.value) {
            (&Tag::DIGEST, KeyParameterValue::Digest(d)) => digest = *d,
            (&Tag::PADDING, KeyParameterValue::PaddingMode(p)) => padding = *p,
            (&Tag::RSA_OAEP_MGF_DIGEST, KeyParameterValue::Digest(d)) => mgf1_explicit = Some(*d),
            _ => {}
        }
    }

    enforce_authorizations(purpose, digest, padding, mgf1_explicit, authorizations)?;

    // An unspecified MGF1 digest defaults to SHA-1, matching KeyMint.
    let mgf1_digest = mgf1_explicit.unwrap_or(Digest::SHA1);

    let op = SwKeyMintOperation {
        state: Mutex::new(SwOpState {
            pkcs8: pkcs8.to_vec(),
            purpose,
            digest,
            padding,
            mgf1_digest,
            buf: Vec::new(),
            finished: false,
        }),
    };
    let binder = BnKeyMintOperation::new_binder(op, BinderFeatures::default());
    // Per-operation auth tokens are matched by challenge, so it must be unpredictable.
    Ok(BeginResult { challenge: random(), params: Vec::new(), operation: Some(binder) })
}
