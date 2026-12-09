/*
 * Copyright (C) 2026 crDroid Android Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package android.security.postprocessor;

/**
 * Software attestation material returned by
 * `IKeystoreCertificatePostProcessor::generateSoftwareAttestation`.
 *
 * @hide
 */
@RustDerive(Clone=true)
parcelable KeyMaterial {
    /**
     * PKCS#8-encoded private key to import into keystore.
     */
    byte[] keyData;
    /**
     * DER-encoded leaf certificate for the generated key.
     */
    byte[] certificate;
    /**
     * Concatenation of the DER-encoded remaining certificates (root last).
     */
    byte[] certificateChain;
}
